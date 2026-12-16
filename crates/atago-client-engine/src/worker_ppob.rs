//! Preemptible off-main-thread worker orchestration for online PPOB intents (`12B-4δ3`).

use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::DeviceSignerPort;
use tokio::sync::{broadcast, mpsc, oneshot, watch};

use crate::engine_core::ClientEngineCore;
use crate::error::ClientEngineError;
use crate::receipt::ReceiptViewState;
use crate::types::{AppViewState, EngineEvent, Intent, TimeSource};
use crate::worker::{await_preemptible, intent_label, publish_command_error, WorkerMessage};

type PpobWorkerOutcome = (
    Result<(AppViewState, Option<ReceiptViewState>), ClientEngineError>,
    bool,
);

/// Handles online PPOB network intents inside the dedicated background worker loop.
pub(crate) async fn handle_ppob_network_message<S, P, D, E, T>(
    core: &mut ClientEngineCore<S, P, D, E, T>,
    intent: Intent,
    reply: oneshot::Sender<Result<AppViewState, ClientEngineError>>,
    rx: &mut mpsc::UnboundedReceiver<WorkerMessage>,
    event_tx: &broadcast::Sender<EngineEvent>,
    state_tx: &watch::Sender<AppViewState>,
    interval: &mut tokio::time::Interval,
) -> bool
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    let cmd_name = intent_label(&intent);
    let (res, keep_running) =
        run_cancellable_ppob_intent(core, intent, rx, event_tx, state_tx, interval).await;
    match res {
        Ok((state, updated_receipt)) => {
            let _ = state_tx.send(state.clone());
            let _ = event_tx.send(EngineEvent::StateUpdated(state.clone()));
            if let Some(receipt) = updated_receipt {
                let _ = event_tx.send(EngineEvent::ReceiptIssued {
                    session_epoch: state.session_epoch,
                    receipt,
                });
            }
            let _ = reply.send(Ok(state));
        }
        Err(err) => {
            publish_command_error(core, cmd_name, &err, event_tx, state_tx);
            let _ = reply.send(Err(err));
        }
    }
    keep_running
}

async fn run_cancellable_ppob_intent<S, P, D, E, T>(
    core: &mut ClientEngineCore<S, P, D, E, T>,
    intent: Intent,
    rx: &mut mpsc::UnboundedReceiver<WorkerMessage>,
    event_tx: &broadcast::Sender<EngineEvent>,
    state_tx: &watch::Sender<AppViewState>,
    interval: &mut tokio::time::Interval,
) -> PpobWorkerOutcome
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    match intent {
        Intent::PpobInquiry(req) => {
            let prep = match core.prepare_ppob_inquiry(*req) {
                Ok(p) => p,
                Err(err) => return (Err(err), true),
            };
            let (res, keep) = await_preemptible(
                prep.client.post_ppob_inquiry(&prep.input),
                core,
                rx,
                event_tx,
                state_tx,
                interval,
            )
            .await;
            if !keep {
                return (Err(ClientEngineError::WorkerChannelClosed), false);
            }
            let snap = match res {
                Ok(r) => r,
                Err(err) => return (Err(err), true),
            };
            match core.apply_ppob_intent_reply(prep.epoch, prep.input.intent_id, &snap, None) {
                Ok(rcpt) => (Ok((core.view_state(), rcpt)), true),
                Err(err) => (Err(err), true),
            }
        }
        Intent::ExecutePpobOrder(req) => {
            let prep = match core.prepare_ppob_execute(*req) {
                Ok(p) => p,
                Err(err) => return (Err(err), true),
            };
            let (res, keep) = await_preemptible(
                prep.client.post_ppob_execute(&prep.input),
                core,
                rx,
                event_tx,
                state_tx,
                interval,
            )
            .await;
            if !keep {
                return (Err(ClientEngineError::WorkerChannelClosed), false);
            }
            let snap = match res {
                Ok(r) => r,
                Err(err) => return (Err(err), true),
            };
            match core.apply_ppob_intent_reply(
                prep.epoch,
                prep.input.intent_id,
                &snap,
                prep.input.product_name.as_deref(),
            ) {
                Ok(rcpt) => (Ok((core.view_state(), rcpt)), true),
                Err(err) => (Err(err), true),
            }
        }
        Intent::PollPpobOrderStatus { intent_id } => {
            let prep = match core.prepare_ppob_status(intent_id) {
                Ok(p) => p,
                Err(err) => return (Err(err), true),
            };
            let (res, keep) = await_preemptible(
                prep.client.post_ppob_status(&prep.intent_id),
                core,
                rx,
                event_tx,
                state_tx,
                interval,
            )
            .await;
            if !keep {
                return (Err(ClientEngineError::WorkerChannelClosed), false);
            }
            let snap = match res {
                Ok(r) => r,
                Err(err) => return (Err(err), true),
            };
            match core.apply_ppob_intent_reply(prep.epoch, prep.intent_id, &snap, None) {
                Ok(rcpt) => (Ok((core.view_state(), rcpt)), true),
                Err(err) => (Err(err), true),
            }
        }
        _ => (Err(ClientEngineError::PpobInvalidRequest), true),
    }
}
