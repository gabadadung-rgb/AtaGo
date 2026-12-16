//! Online Jalur B PPOB Non-Custodial orchestration (`inquiry`, `execute`, `status`, Zero-HPP).

use atago_core::constants::UUID_LEN;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::DeviceSignerPort;

use super::{ClientEngineCore, DispatchOutput};
use crate::error::ClientEngineError;
use crate::ppob_types::{
    ClientPpobIntentSnapshot, PpobExecuteInput, PpobInquiryInput, ReceiptPpobDetailsView,
};
use crate::receipt::{build_receipt_view, BuildReceiptInput, ReceiptKind, ReceiptViewState};
use crate::types::{EngineEvent, TimeSource};
use crate::wire_client::JalurASyncClient;

/// Prepared non-borrowing snapshot for `POST /v1/ppob/inquiry`.
pub(crate) struct PreparedPpobInquiry {
    pub(crate) epoch: u64,
    pub(crate) client: JalurASyncClient,
    pub(crate) input: PpobInquiryInput,
}

/// Prepared non-borrowing snapshot for `POST /v1/ppob/execute`.
pub(crate) struct PreparedPpobExecute {
    pub(crate) epoch: u64,
    pub(crate) client: JalurASyncClient,
    pub(crate) input: PpobExecuteInput,
}

/// Prepared non-borrowing snapshot for `POST /v1/ppob/status`.
pub(crate) struct PreparedPpobStatus {
    pub(crate) epoch: u64,
    pub(crate) client: JalurASyncClient,
    pub(crate) intent_id: [u8; UUID_LEN],
}

fn rebuild_ppob_receipt_from_reply(
    existing: &ReceiptViewState,
    reply: &ClientPpobIntentSnapshot,
    name_hint: Option<&str>,
) -> Option<ReceiptViewState> {
    if existing.kind != ReceiptKind::PpobReceipt {
        return None;
    }
    let prev = existing.ppob_details.as_ref()?;
    let product_name = name_hint
        .filter(|n| !n.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| prev.product_name.clone());
    let bill_i64 = i64::try_from(reply.bill_amount_minor).unwrap_or(prev.bill_amount_minor);
    let admin_i64 = i64::try_from(reply.customer_admin_minor).unwrap_or(prev.customer_admin_minor);
    Some(build_receipt_view(BuildReceiptInput {
        receipt_id: existing.receipt_id,
        kind: ReceiptKind::PpobReceipt,
        store_name: existing.store_name.clone(),
        occurred_at_micros: existing.occurred_at_micros,
        cashier_actor_id: existing.cashier_actor_id,
        approver_actor_id: existing.approver_actor_id,
        reversal_of: existing.reversal_of,
        receipt_seq: existing.receipt_seq,
        order_label: existing.order_label.clone(),
        lines: existing.lines.clone(),
        discount_minor: existing.discount_minor,
        service_charge_minor: existing.service_charge_minor,
        tax_minor: existing.tax_minor,
        rounding_minor: existing.rounding_minor,
        total_minor: existing.total_minor,
        payment_legs: existing.payment_legs.clone(),
        container_summary: existing.container_summary.clone(),
        ppob_details: Some(ReceiptPpobDetailsView {
            product_code: reply.product_code.clone(),
            product_name,
            product_kind: reply.product_kind,
            customer_target_masked: reply.customer_target_masked.clone(),
            bill_amount_minor: bill_i64,
            customer_admin_minor: admin_i64,
            biller_status: reply.biller_status,
            serial_or_token: reply.serial_or_token.clone(),
            biller_ref: Some(reply.external_ref.clone()),
        }),
        note: existing.note.clone(),
        cash_received_minor: existing.cash_received_minor,
        change_minor: existing.change_minor,
    }))
}

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    fn clone_unlocked_sync_client(&mut self) -> Result<(u64, JalurASyncClient), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let client = self
            .sync_client
            .clone()
            .ok_or(ClientEngineError::SyncNotConfigured)?;
        Ok((self.session_epoch, client))
    }

    pub(crate) fn prepare_ppob_inquiry(
        &mut self,
        input: PpobInquiryInput,
    ) -> Result<PreparedPpobInquiry, ClientEngineError> {
        let (epoch, client) = self.clone_unlocked_sync_client()?;
        Ok(PreparedPpobInquiry {
            epoch,
            client,
            input,
        })
    }

    pub(crate) fn prepare_ppob_execute(
        &mut self,
        input: PpobExecuteInput,
    ) -> Result<PreparedPpobExecute, ClientEngineError> {
        let (epoch, client) = self.clone_unlocked_sync_client()?;
        Ok(PreparedPpobExecute {
            epoch,
            client,
            input,
        })
    }

    pub(crate) fn prepare_ppob_status(
        &mut self,
        intent_id: [u8; UUID_LEN],
    ) -> Result<PreparedPpobStatus, ClientEngineError> {
        let (epoch, client) = self.clone_unlocked_sync_client()?;
        Ok(PreparedPpobStatus {
            epoch,
            client,
            intent_id,
        })
    }

    pub(crate) fn apply_ppob_intent_reply(
        &mut self,
        expected_epoch: u64,
        expected_intent_id: [u8; UUID_LEN],
        reply: &ClientPpobIntentSnapshot,
        product_name_hint: Option<&str>,
    ) -> Result<Option<ReceiptViewState>, ClientEngineError> {
        self.ensure_same_unlocked_epoch(expected_epoch)?;
        if reply.intent_id != expected_intent_id {
            return Err(ClientEngineError::PpobIntentMismatch);
        }
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.active_ppob_intent = Some(reply.clone());
        let updated_receipt = if self.last_ppob_receipt_intent_id == Some(reply.intent_id) {
            self.last_receipt
                .as_ref()
                .and_then(|r| rebuild_ppob_receipt_from_reply(r, reply, product_name_hint))
        } else {
            None
        };
        if let Some(ref rcpt) = updated_receipt {
            self.last_receipt = Some(rcpt.clone());
        }
        self.touch_unlocked(now)?;
        Ok(updated_receipt)
    }

    fn finish_ppob_online_output(&self, updated: Option<ReceiptViewState>) -> DispatchOutput {
        let state = self.build_view_state();
        let mut events = vec![EngineEvent::StateUpdated(state.clone())];
        if let Some(receipt) = updated {
            events.push(EngineEvent::ReceiptIssued {
                session_epoch: state.session_epoch,
                receipt,
            });
        }
        DispatchOutput { events, state }
    }

    pub(super) async fn run_ppob_inquiry_sequence(
        &mut self,
        input: PpobInquiryInput,
    ) -> Result<DispatchOutput, ClientEngineError> {
        let prep = self.prepare_ppob_inquiry(input)?;
        let reply = prep.client.post_ppob_inquiry(&prep.input).await?;
        self.apply_ppob_intent_reply(prep.epoch, prep.input.intent_id, &reply, None)?;
        Ok(self.finish_ppob_online_output(None))
    }

    pub(super) async fn run_ppob_execute_sequence(
        &mut self,
        input: PpobExecuteInput,
    ) -> Result<DispatchOutput, ClientEngineError> {
        let prep = self.prepare_ppob_execute(input)?;
        let reply = prep.client.post_ppob_execute(&prep.input).await?;
        let updated = self.apply_ppob_intent_reply(
            prep.epoch,
            prep.input.intent_id,
            &reply,
            prep.input.product_name.as_deref(),
        )?;
        Ok(self.finish_ppob_online_output(updated))
    }

    pub(super) async fn run_ppob_poll_sequence(
        &mut self,
        intent_id: [u8; UUID_LEN],
    ) -> Result<DispatchOutput, ClientEngineError> {
        let prep = self.prepare_ppob_status(intent_id)?;
        let reply = prep.client.post_ppob_status(&prep.intent_id).await?;
        let updated = self.apply_ppob_intent_reply(prep.epoch, prep.intent_id, &reply, None)?;
        Ok(self.finish_ppob_online_output(updated))
    }
}
