//! Cross-shift `TenderSaga` takeover (`E-258`), idle-lock restoration, and Zero-HPP view builders.

use atago_core::ext_step_up::{StepUpEvidence, StepUpReasonCode};
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::LocationId;
use atago_core::payload::encode_validated_payload;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::DeviceSignerPort;
use atago_core::tender_saga_takeover::{
    encode_tender_saga_takeover_body, parse_tender_saga_takeover, TenderSagaTakeoverOutcome,
    TenderSagaTakeoverSpec, EVENT_TYPE_TENDER_SAGA_TAKEOVER, TENDER_SAGA_TAKEOVER_SCHEMA_VERSION,
};
use atago_vault_sql::record::{SignedRecordInput, StepUpApproval};
use atago_vault_sql::tender_sagas::{TenderSagaRecord, TenderSagaStatus};

use super::sale_v2_flows::parse_payment_method_code;
use super::tender_saga_support::recompute_saga_status;
use super::{ActiveSession, ClientEngineCore};
use crate::error::ClientEngineError;
use crate::types::{
    ClaimableTenderSagaView, TakeoverTenderSagaRequest, TenderLegView, TenderSagaView, TimeSource,
};

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    pub(super) fn restore_active_saga_cart_for_active_actor(&mut self) {
        let Some(actor_id) = self.active_session.as_ref().map(ActiveSession::actor_id) else {
            return;
        };
        let Some(guard) = self.guard.as_ref() else {
            return;
        };
        let Ok(Some(saga)) = guard.load_active_tender_saga(&self.config.tenant_id, &actor_id)
        else {
            return;
        };
        self.cart.clear();
        for line in &saga.bill.lines {
            self.cart.insert(line.item_id, line.qty_scaled);
        }
    }

    pub(super) fn discard_uncommitted_sagas_before_shift_change(&mut self) {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        let Some(actor_id) = self.active_session.as_ref().map(ActiveSession::actor_id) else {
            return;
        };
        if let Some(guard) = self.guard.as_mut() {
            let mut session = super::vault_v2_session::make_active_vault_session(
                &mut self.v2_idle_tracker,
                &self.key_page,
                &mut self.vault,
            );
            let _ = guard.discard_uncommitted_draft_sagas(
                &mut session,
                now,
                &self.config.tenant_id,
                &actor_id,
            );
        }
    }

    pub(super) fn build_active_tender_saga_view(&self) -> Option<TenderSagaView> {
        let actor_id = self.active_session.as_ref().map(ActiveSession::actor_id)?;
        let guard = self.guard.as_ref()?;
        let saga = guard
            .load_active_tender_saga(&self.config.tenant_id, &actor_id)
            .ok()??;
        to_tender_saga_view(&saga).ok()
    }

    pub(super) fn build_claimable_tender_saga_views(&self) -> Vec<ClaimableTenderSagaView> {
        let Some(actor_id) = self.active_session.as_ref().map(ActiveSession::actor_id) else {
            return Vec::new();
        };
        let Some(guard) = self.guard.as_ref() else {
            return Vec::new();
        };
        let Ok(sagas) = guard.list_claimable_tender_sagas(&self.config.tenant_id, &actor_id) else {
            return Vec::new();
        };
        sagas
            .iter()
            .filter_map(|s| to_claimable_view(s).ok())
            .collect()
    }

    pub(super) fn handle_takeover_tender_saga(
        &mut self,
        req: TakeoverTenderSagaRequest,
    ) -> Result<(), ClientEngineError> {
        let (now, occurred_at, actor_id, cert_validity) = self.prepare_signed_write()?;
        if !self.cart.is_empty() {
            return Err(ClientEngineError::TenderSagaTakeoverNotAllowed);
        }
        let guard_ref = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        if guard_ref
            .load_active_tender_saga(&self.config.tenant_id, &actor_id)?
            .is_some()
        {
            return Err(ClientEngineError::TenderSagaTakeoverNotAllowed);
        }
        let mut saga = guard_ref
            .load_tender_saga_by_id(&self.config.tenant_id, &req.saga_id)?
            .ok_or(ClientEngineError::TenderSagaNotFound)?;
        let captured_ext_count = saga.captured_external_legs_count();
        let captured_ext_minor = saga.captured_external_total_minor();
        if saga.status.is_terminal()
            || saga.owner_actor_id == actor_id
            || captured_ext_count == 0
            || captured_ext_minor == 0
        {
            return Err(ClientEngineError::TenderSagaTakeoverNotAllowed);
        }
        let count_u64 =
            u64::try_from(captured_ext_count).map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
        let spec = TenderSagaTakeoverSpec {
            actor_id,
            saga_id: saga.saga_id,
            location_id: LocationId::from_bytes(saga.bill.location_id),
            from_actor_id: saga.owner_actor_id,
            bill_snapshot_digest: saga.bill_snapshot_digest,
            net_payable_minor: saga.bill.net_payable_minor,
            captured_total_minor: captured_ext_minor,
            captured_external_legs_count: count_u64,
            outcome: req.outcome,
            note: req.note,
            step_up: StepUpEvidence {
                reason_code: StepUpReasonCode::TenderSagaTakeover,
                threshold_value: 0,
                observed_value: captured_ext_minor,
            },
        };
        let body_cbor = encode_tender_saga_takeover_body(&spec)?;
        let full_payload = encode_validated_payload(
            TENDER_SAGA_TAKEOVER_SCHEMA_VERSION,
            EVENT_TYPE_TENDER_SAGA_TAKEOVER,
            &body_cbor,
            &actor_id,
        )?;
        let _ = parse_tender_saga_takeover(&full_payload)?;

        let event_id = self.fresh_event_id(occurred_at)?;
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
                schema: TENDER_SAGA_TAKEOVER_SCHEMA_VERSION,
                event_type: EVENT_TYPE_TENDER_SAGA_TAKEOVER,
                body_cbor: &body_cbor,
                occurred_at_micros: occurred_at,
                cert_validity,
                step_up: Some(StepUpApproval {
                    approver_signer: &req.approver.signer,
                }),
            },
        )?;

        saga.owner_actor_id = actor_id;
        saga.takeover_event_id = Some(event_id);
        match req.outcome {
            TenderSagaTakeoverOutcome::ClaimedForCompletion => {
                recompute_saga_status(&mut saga);
            }
            TenderSagaTakeoverOutcome::ClaimedForCompensation => {
                saga.status = TenderSagaStatus::CompensatingRequired;
            }
        }
        saga.updated_at_micros = committed_at.max(0);
        self.persist_saga_record(now, &saga)?;
        self.cart.clear();
        for line in &saga.bill.lines {
            self.cart.insert(line.item_id, line.qty_scaled);
        }
        self.touch_unlocked(now)
    }
}

fn to_tender_saga_view(saga: &TenderSagaRecord) -> Result<TenderSagaView, ClientEngineError> {
    let net_payable_minor = i64::try_from(saga.bill.net_payable_minor)
        .map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
    let captured_total_minor = i64::try_from(saga.captured_total_minor())
        .map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
    let remaining_payable_minor = net_payable_minor.saturating_sub(captured_total_minor);
    let mut legs = Vec::with_capacity(saga.legs.len());
    for leg in &saga.legs {
        let method = parse_payment_method_code(&leg.method_code)?;
        let amount_minor =
            i64::try_from(leg.amount_minor).map_err(|_| ClientEngineError::InvalidPaymentPlan)?;
        legs.push(TenderLegView {
            leg_id: leg.leg_id,
            method,
            amount_minor,
            external_ref: leg.external_ref.clone(),
            status: leg.status,
            payment_instruction: leg.payment_instruction.clone(),
            expires_at_us: leg.expires_at_us,
            va_invoice_authorized: leg.va_invoice_authorized,
            compensation_kind: leg.compensation.as_ref().map(|c| c.kind),
            compensation_reference: leg.compensation.as_ref().map(|c| c.reference.clone()),
        });
    }
    Ok(TenderSagaView {
        saga_id: saga.saga_id,
        owner_actor_id: saga.owner_actor_id,
        status: saga.status,
        bill_snapshot_digest: saga.bill_snapshot_digest,
        net_payable_minor,
        captured_total_minor,
        remaining_payable_minor,
        captured_external_legs_count: saga.captured_external_legs_count(),
        pending_external_legs_count: saga.pending_external_legs_count(),
        price_frozen: super::tender_saga_support::saga_is_price_frozen(saga),
        legs,
        sealed_sale_event_id: saga.sealed_sale_event_id,
        takeover_event_id: saga.takeover_event_id,
    })
}

fn to_claimable_view(
    saga: &TenderSagaRecord,
) -> Result<ClaimableTenderSagaView, ClientEngineError> {
    Ok(ClaimableTenderSagaView {
        saga_id: saga.saga_id,
        from_actor_id: saga.owner_actor_id,
        status: saga.status,
        net_payable_minor: i64::try_from(saga.bill.net_payable_minor)
            .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
        captured_total_minor: i64::try_from(saga.captured_external_total_minor())
            .map_err(|_| ClientEngineError::InvalidPaymentPlan)?,
        captured_external_legs_count: saga.captured_external_legs_count(),
        pending_external_legs_count: saga.pending_external_legs_count(),
        updated_at_micros: saga.updated_at_micros,
    })
}
