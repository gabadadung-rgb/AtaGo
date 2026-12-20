//! Persistent multi-payment `TenderSaga` state machine (`RFC 12B-4 §2.3–§2.4; ADR-0170 D2–D4`).
//!
//! Enforces Price Freeze, External-First / Residual-Last, No Silent Drop, PCI-DSS Zero-Scope,
//! ECR write-ahead anti-double-charge inquiry lock, and mandatory compensation on abort.

use std::sync::Arc;

use atago_core::constants::UUID_LEN;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::DeviceSignerPort;
use atago_core::tender_saga_takeover::compute_bill_snapshot_digest;
use atago_vault_sql::tender_sagas::{
    StoredTenderSagaLeg, TenderLegStatus, TenderSagaRecord, TenderSagaStatus,
};

use super::sale_v2_flows::compute_v2_bill;
use super::tender_saga_support::{
    build_placeholder_checkout_req, build_stored_bill_snapshot, has_unresolved_ecr_inquiry,
    hex_short_id, positive_u64, recompute_saga_status, saga_is_price_frozen, to_core_bill_snapshot,
    validate_ecr_key, validate_external_leg_addition,
};
use super::{ActiveSession, ClientEngineCore};
use crate::digital_payment_wire::{
    ClientCreateDpIntentInput, ClientDpChannel, ClientDpIntentSnapshot, ClientDpIntentStatus,
};
use crate::edc_port::{
    validate_and_format_ecr_slip_ref, validate_and_format_standalone_edc_ref, EcrCardKind,
    EcrInquiryRequest, EcrSaleRequest, EcrTxOutcome, EdcPortError, StandaloneEdcSlipInput,
};
use crate::error::ClientEngineError;
use crate::types::{BeginTenderSagaRequest, TimeSource};
use crate::wire_client::JalurASyncClient;

pub(crate) struct PreparedDpCreate {
    pub(crate) epoch: u64,
    pub(crate) client: JalurASyncClient,
    pub(crate) saga_id: [u8; UUID_LEN],
    pub(crate) input: ClientCreateDpIntentInput,
}

pub(crate) struct PreparedDpLookup {
    pub(crate) epoch: u64,
    pub(crate) client: JalurASyncClient,
    pub(crate) saga_id: [u8; UUID_LEN],
    pub(crate) intent_id: [u8; UUID_LEN],
}

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    pub(super) fn ensure_no_frozen_tender_saga(&self) -> Result<(), ClientEngineError> {
        let Some(actor_id) = self.active_session.as_ref().map(ActiveSession::actor_id) else {
            return Ok(());
        };
        let Some(guard) = self.guard.as_ref() else {
            return Ok(());
        };
        if let Some(saga) = guard.load_active_tender_saga(&self.config.tenant_id, &actor_id)? {
            if saga_is_price_frozen(&saga) {
                return Err(ClientEngineError::TenderSagaActiveCartFrozen);
            }
        }
        Ok(())
    }

    pub(super) fn handle_begin_tender_saga(
        &mut self,
        req: BeginTenderSagaRequest,
    ) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        if req.saga_id == [0u8; UUID_LEN] {
            return Err(ClientEngineError::InvalidPaymentPlan);
        }
        if self.cart.is_empty() {
            return Err(ClientEngineError::EmptyCart);
        }
        let actor_id = self
            .active_session
            .as_ref()
            .map(ActiveSession::actor_id)
            .ok_or(ClientEngineError::VaultLocked)?;
        let location_id = self.require_configured_location()?;
        if let Some(existing) = self
            .guard
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?
            .load_active_tender_saga(&self.config.tenant_id, &actor_id)?
        {
            if existing.saga_id == req.saga_id {
                return self.touch_unlocked(now);
            }
            return Err(ClientEngineError::TenderSagaActiveCartFrozen);
        }
        let cart_view = self.build_cart_view()?;
        if cart_view.lines.is_empty() || cart_view.total_minor <= 0 {
            return Err(ClientEngineError::EmptyCart);
        }
        let temp_checkout = build_placeholder_checkout_req(&req);
        let computed = compute_v2_bill(&cart_view.lines, &temp_checkout)?;
        let stored_bill =
            build_stored_bill_snapshot(location_id, &cart_view.lines, &req, &computed)?;
        let digest = compute_bill_snapshot_digest(&to_core_bill_snapshot(&stored_bill)?)?;
        let updated_at_micros = self.time_source.now_unix_micros().max(0);
        let record = TenderSagaRecord {
            tenant_id: self.config.tenant_id,
            saga_id: req.saga_id,
            owner_actor_id: actor_id,
            status: TenderSagaStatus::DraftCart,
            bill_snapshot_digest: digest,
            bill: stored_bill,
            legs: Vec::new(),
            sealed_sale_event_id: None,
            takeover_event_id: None,
            updated_at_micros,
        };
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        guard.upsert_tender_saga(&mut session, now, &record)?;
        self.touch_unlocked(now)
    }

    pub(super) fn handle_capture_standalone_edc_leg(
        &mut self,
        amount_minor: i64,
        slip: StandaloneEdcSlipInput,
    ) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let external_ref = validate_and_format_standalone_edc_ref(&slip)?;
        let amount_u64 = positive_u64(amount_minor)?;
        let mut saga = self.load_owned_active_saga()?;
        validate_external_leg_addition(&saga, amount_u64)?;
        let leg_id = self.fresh_uuid_bytes()?;
        saga.legs.push(StoredTenderSagaLeg {
            leg_id,
            method_code: slip.card_kind.method_code().to_owned(),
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
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        guard.upsert_tender_saga(&mut session, now, &saga)?;
        self.touch_unlocked(now)
    }

    pub(super) fn handle_capture_ecr_edc_leg(
        &mut self,
        amount_minor: i64,
        card_kind: EcrCardKind,
        ecr_idempotency_key: String,
    ) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        validate_ecr_key(&ecr_idempotency_key)?;
        let amount_u64 = positive_u64(amount_minor)?;
        let port = self
            .edc_port
            .as_ref()
            .map(Arc::clone)
            .ok_or(ClientEngineError::EdcPort(
                EdcPortError::TerminalUnavailable,
            ))?;
        let mut saga = self.load_owned_active_saga()?;
        if has_unresolved_ecr_inquiry(&saga) {
            return Err(ClientEngineError::EcrInquiryRequiredBeforeRetry);
        }
        validate_external_leg_addition(&saga, amount_u64)?;
        let leg_id = self.fresh_uuid_bytes()?;
        let invoice_ref = hex_short_id(&saga.saga_id);
        // Write-ahead persistence BEFORE calling terminal to survive crashes / dropped links.
        saga.legs.push(StoredTenderSagaLeg {
            leg_id,
            method_code: card_kind.method_code().to_owned(),
            amount_minor: amount_u64,
            external_ref: String::new(),
            status: TenderLegStatus::EcrInquiryRequired,
            gateway_profile_id: None,
            gateway_channel: None,
            payment_instruction: None,
            expires_at_us: None,
            ecr_idempotency_key: Some(ecr_idempotency_key.clone()),
            va_invoice_authorized: false,
            compensation: None,
        });
        recompute_saga_status(&mut saga);
        saga.updated_at_micros = self.time_source.now_unix_micros().max(0);
        self.persist_saga_record(now, &saga)?;

        let outcome = port.ecr_sale(&EcrSaleRequest {
            amount_minor: amount_u64,
            invoice_ref,
            ecr_idempotency_key,
            expected_card_kind: card_kind,
        });
        self.apply_ecr_outcome(now, &mut saga, leg_id, card_kind, outcome)
    }

    pub(super) fn handle_inquire_last_ecr_tx(
        &mut self,
        leg_id: [u8; UUID_LEN],
    ) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let port = self
            .edc_port
            .as_ref()
            .map(Arc::clone)
            .ok_or(ClientEngineError::EdcPort(
                EdcPortError::TerminalUnavailable,
            ))?;
        let mut saga = self.load_owned_active_saga()?;
        let (card_kind, ecr_key) = {
            let leg = saga
                .legs
                .iter()
                .find(|l| l.leg_id == leg_id)
                .ok_or(ClientEngineError::TenderSagaInvalidState)?;
            if leg.status != TenderLegStatus::EcrInquiryRequired {
                return Err(ClientEngineError::TenderSagaInvalidState);
            }
            let kind = match leg.method_code.as_str() {
                "EDC_DEBIT" => EcrCardKind::Debit,
                "EDC_CREDIT" => EcrCardKind::Credit,
                _ => return Err(ClientEngineError::TenderSagaInvalidState),
            };
            let key = leg
                .ecr_idempotency_key
                .clone()
                .ok_or(ClientEngineError::TenderSagaInvalidState)?;
            (kind, key)
        };
        let outcome = port.ecr_last_tx_inquiry(&EcrInquiryRequest {
            invoice_ref: hex_short_id(&saga.saga_id),
            ecr_idempotency_key: ecr_key,
        });
        self.apply_ecr_outcome(now, &mut saga, leg_id, card_kind, outcome)
    }

    fn apply_ecr_outcome(
        &mut self,
        now: MonotonicMicros,
        saga: &mut TenderSagaRecord,
        leg_id: [u8; UUID_LEN],
        card_kind: EcrCardKind,
        outcome: Result<EcrTxOutcome, EdcPortError>,
    ) -> Result<(), ClientEngineError> {
        match outcome {
            Ok(EcrTxOutcome::Approved(slip)) => {
                let ext_ref = validate_and_format_ecr_slip_ref(&slip, card_kind)?;
                if let Some(leg) = saga.legs.iter_mut().find(|l| l.leg_id == leg_id) {
                    leg.external_ref = ext_ref;
                    leg.status = TenderLegStatus::Captured;
                }
                recompute_saga_status(saga);
                saga.updated_at_micros = self.time_source.now_unix_micros().max(0);
                self.persist_saga_record(now, saga)?;
                self.touch_unlocked(now)
            }
            Ok(EcrTxOutcome::Declined { .. } | EcrTxOutcome::NotFound) => {
                if let Some(leg) = saga.legs.iter_mut().find(|l| l.leg_id == leg_id) {
                    leg.status = TenderLegStatus::Cancelled;
                }
                recompute_saga_status(saga);
                saga.updated_at_micros = self.time_source.now_unix_micros().max(0);
                self.persist_saga_record(now, saga)?;
                self.touch_unlocked(now)
            }
            Err(err) => Err(ClientEngineError::EdcPort(err)),
        }
    }

    pub(crate) fn prepare_dp_create_leg(
        &mut self,
        intent_id: [u8; UUID_LEN],
        profile_id: [u8; UUID_LEN],
        channel: ClientDpChannel,
        amount_minor: i64,
        ttl_us: Option<i64>,
    ) -> Result<PreparedDpCreate, ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        if intent_id == [0u8; UUID_LEN] || profile_id == [0u8; UUID_LEN] {
            return Err(ClientEngineError::InvalidPaymentPlan);
        }
        let amount_u64 = positive_u64(amount_minor)?;
        let client = self
            .sync_client
            .clone()
            .ok_or(ClientEngineError::SyncNotConfigured)?;
        let mut saga = self.load_owned_active_saga()?;
        let existing_same = saga.legs.iter().find(|l| l.leg_id == intent_id);
        if let Some(existing) = existing_same {
            if existing.amount_minor != amount_u64
                || existing.gateway_profile_id != Some(profile_id)
                || existing.gateway_channel.as_deref() != Some(channel.as_code())
            {
                return Err(ClientEngineError::IdempotencyConflict);
            }
        } else {
            validate_external_leg_addition(&saga, amount_u64)?;
            saga.legs.push(StoredTenderSagaLeg {
                leg_id: intent_id,
                method_code: "DIGITAL_CLEARING".to_owned(),
                amount_minor: amount_u64,
                external_ref: String::new(),
                status: TenderLegStatus::PendingGatewayCreate,
                gateway_profile_id: Some(profile_id),
                gateway_channel: Some(channel.as_code().to_owned()),
                payment_instruction: None,
                expires_at_us: None,
                ecr_idempotency_key: None,
                va_invoice_authorized: false,
                compensation: None,
            });
            recompute_saga_status(&mut saga);
            saga.updated_at_micros = self.time_source.now_unix_micros().max(0);
            self.persist_saga_record(now, &saga)?;
        }
        Ok(PreparedDpCreate {
            epoch: self.session_epoch,
            client,
            saga_id: saga.saga_id,
            input: ClientCreateDpIntentInput {
                intent_id,
                profile_id,
                location_id: saga.bill.location_id,
                channel,
                gross_minor: amount_u64,
                ttl_us,
            },
        })
    }

    pub(crate) fn prepare_dp_lookup_leg(
        &mut self,
        intent_id: [u8; UUID_LEN],
    ) -> Result<PreparedDpLookup, ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let client = self
            .sync_client
            .clone()
            .ok_or(ClientEngineError::SyncNotConfigured)?;
        let saga = self.load_owned_active_saga()?;
        if !saga
            .legs
            .iter()
            .any(|l| l.leg_id == intent_id && l.method_code == "DIGITAL_CLEARING")
        {
            return Err(ClientEngineError::TenderSagaInvalidState);
        }
        Ok(PreparedDpLookup {
            epoch: self.session_epoch,
            client,
            saga_id: saga.saga_id,
            intent_id,
        })
    }

    pub(crate) fn apply_dp_intent_reply(
        &mut self,
        expected_epoch: u64,
        saga_id: [u8; UUID_LEN],
        reply: &ClientDpIntentSnapshot,
        enter_compensation_if_paid: bool,
    ) -> Result<(), ClientEngineError> {
        self.ensure_same_unlocked_epoch(expected_epoch)?;
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        let mut saga = self
            .guard
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?
            .load_tender_saga_by_id(&self.config.tenant_id, &saga_id)?
            .ok_or(ClientEngineError::TenderSagaNotFound)?;
        let leg = saga
            .legs
            .iter_mut()
            .find(|l| l.leg_id == reply.intent_id)
            .ok_or(ClientEngineError::TenderSagaInvalidState)?;
        if leg.amount_minor != reply.gross_minor {
            return Err(ClientEngineError::InvalidServerResponse);
        }
        leg.external_ref = reply.external_ref.clone();
        leg.payment_instruction = Some(reply.payment_instruction.clone());
        leg.expires_at_us = Some(reply.expires_at_us);
        leg.status = match reply.status {
            ClientDpIntentStatus::Pending => {
                if leg.va_invoice_authorized {
                    TenderLegStatus::Captured
                } else {
                    TenderLegStatus::PendingGatewayPayment
                }
            }
            ClientDpIntentStatus::Paid
            | ClientDpIntentStatus::Settled
            | ClientDpIntentStatus::OrphanOverpaid => TenderLegStatus::Captured,
            ClientDpIntentStatus::Expired | ClientDpIntentStatus::Cancelled => {
                TenderLegStatus::Cancelled
            }
        };
        if enter_compensation_if_paid && reply.status.is_paid_or_settled() {
            saga.status = TenderSagaStatus::CompensatingRequired;
        } else {
            recompute_saga_status(&mut saga);
        }
        saga.updated_at_micros = self.time_source.now_unix_micros().max(0);
        self.persist_saga_record(now, &saga)?;
        self.touch_unlocked(now)
    }

    pub(super) fn handle_authorize_va_invoice(
        &mut self,
        intent_id: [u8; UUID_LEN],
    ) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let mut saga = self.load_owned_active_saga()?;
        if saga.status == TenderSagaStatus::CompensatingRequired {
            return Err(ClientEngineError::TenderSagaInvalidState);
        }
        let leg = saga
            .legs
            .iter_mut()
            .find(|l| l.leg_id == intent_id)
            .ok_or(ClientEngineError::TenderSagaInvalidState)?;
        if leg.gateway_channel.as_deref() != Some(ClientDpChannel::VirtualAccount.as_code())
            || leg.status != TenderLegStatus::PendingGatewayPayment
            || leg.external_ref.is_empty()
        {
            return Err(ClientEngineError::TenderSagaInvalidState);
        }
        leg.va_invoice_authorized = true;
        leg.status = TenderLegStatus::Captured;
        recompute_saga_status(&mut saga);
        saga.updated_at_micros = self.time_source.now_unix_micros().max(0);
        self.persist_saga_record(now, &saga)?;
        self.touch_unlocked(now)
    }
}
