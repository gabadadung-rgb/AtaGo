//! Off-main-thread Zero-HPP worker commands for fulfillment tickets, zone-split picking slips,
//! Sandbox Training Mode, and 90-Second Phone Rescue (`12B-5γ5`, `ADR-0174`, `ADR-0171`).
//!
//! Strictly Zero-HPP: exposes no Owner unlock, HPP, cost, margin, or supplier-receipt commands.

use atago_core::constants::{ED25519_PUBKEY_LEN, UUID_LEN};
use atago_core::fulfillment::{FulfillmentStatus, PrintCopyCounter, ReceiptQrCommitment};
use atago_core::ids::ItemId;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::DeviceSignerPort;
use atago_vault_sql::fulfillment_types::{
    HandoverRecordOutcome, NewFulfillmentTicket, NewHandoverEvent, StoredFulfillmentTicket,
};
use tokio::sync::oneshot;

use crate::engine_core::fulfillment_flows::PrintPickingSlipRequest;
use crate::engine_core::phone_rescue::{PhoneRescueReport, PhoneRescueRequest};
use crate::engine_core::ClientEngineCore;
use crate::error::ClientEngineError;
use crate::peer_roster::StoreRosterSnapshot;
use crate::picking_slip::{PickingSlipInput, PickingSlipItemInput, ZonePickingSlipView};
use crate::receipt::ReceiptViewState;
use crate::types::TimeSource;
use crate::worker::{ClientEngineHandle, WorkerMessage};

/// Owned parameters for printing zone-split picking slips via `ClientEngineHandle`.
#[derive(Debug, Clone)]
pub struct OwnedPrintPickingSlipRequest {
    pub ticket_id: [u8; UUID_LEN],
    pub sale_id: [u8; UUID_LEN],
    pub store_name: String,
    pub items: Vec<PickingSlipItemInput>,
    pub qr_commitment: ReceiptQrCommitment,
}

/// Owned parameters for building watermarked sandbox picking slips via `ClientEngineHandle`.
#[derive(Debug, Clone)]
pub struct OwnedSandboxPickingSlipRequest {
    pub ticket_id: [u8; UUID_LEN],
    pub sale_id: [u8; UUID_LEN],
    pub store_name: String,
    pub status: FulfillmentStatus,
    pub items: Vec<PickingSlipItemInput>,
    pub qr_commitment: ReceiptQrCommitment,
    pub print_copy_counts: PrintCopyCounter,
}

/// Owned parameters for executing a Zero-HPP 90-Second Phone Rescue via `ClientEngineHandle`.
#[derive(Debug, Clone)]
pub struct OwnedPhoneRescueRequest {
    pub catalog_snapshot_rkyv: Vec<u8>,
    pub roster_snapshot: StoreRosterSnapshot,
    pub trusted_server_roster_pub: [u8; ED25519_PUBKEY_LEN],
    pub expected_tenant_id: [u8; UUID_LEN],
    pub has_unsynced_local_parked_carts_hint: bool,
}

pub(crate) enum Gamma5WorkerCommand {
    CreateFulfillmentTicket {
        input: NewFulfillmentTicket,
        reply: oneshot::Sender<Result<(), ClientEngineError>>,
    },
    LoadFulfillmentTicket {
        ticket_id: [u8; UUID_LEN],
        reply: oneshot::Sender<Result<Option<StoredFulfillmentTicket>, ClientEngineError>>,
    },
    RecordFulfillmentHandover {
        event: NewHandoverEvent,
        reply: oneshot::Sender<Result<HandoverRecordOutcome, ClientEngineError>>,
    },
    PrintPickingSlip {
        req: OwnedPrintPickingSlipRequest,
        reply: oneshot::Sender<Result<Vec<ZonePickingSlipView>, ClientEngineError>>,
    },
    SandboxActive {
        reply: oneshot::Sender<bool>,
    },
    SandboxStatus {
        reply: oneshot::Sender<Option<(usize, usize)>>,
    },
    EnterSandboxMode {
        reply: oneshot::Sender<Result<usize, ClientEngineError>>,
    },
    ExitSandboxMode {
        reply: oneshot::Sender<Result<bool, ClientEngineError>>,
    },
    SandboxRecordTrainingSale {
        requested: Vec<(ItemId, u64)>,
        cash_received_minor: i64,
        reply: oneshot::Sender<Result<ReceiptViewState, ClientEngineError>>,
    },
    SandboxBuildPickingSlips {
        req: OwnedSandboxPickingSlipRequest,
        reply: oneshot::Sender<Result<Vec<ZonePickingSlipView>, ClientEngineError>>,
    },
    ExecutePhoneRescue {
        req: OwnedPhoneRescueRequest,
        reply: oneshot::Sender<Result<PhoneRescueReport, ClientEngineError>>,
    },
}

pub(crate) fn handle_gamma5_command<S, P, D, E, T>(
    core: &mut ClientEngineCore<S, P, D, E, T>,
    cmd: Gamma5WorkerCommand,
) where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    match cmd {
        Gamma5WorkerCommand::CreateFulfillmentTicket { input, reply } => {
            let _ = reply.send(core.create_fulfillment_ticket(&input));
        }
        Gamma5WorkerCommand::LoadFulfillmentTicket { ticket_id, reply } => {
            let _ = reply.send(core.load_fulfillment_ticket(&ticket_id));
        }
        Gamma5WorkerCommand::RecordFulfillmentHandover { event, reply } => {
            let _ = reply.send(core.record_fulfillment_handover(&event));
        }
        Gamma5WorkerCommand::PrintPickingSlip { req, reply } => {
            let res = core.print_fulfillment_picking_slip(PrintPickingSlipRequest {
                ticket_id: req.ticket_id,
                sale_id: req.sale_id,
                store_name: req.store_name,
                items: req.items,
                qr_commitment: &req.qr_commitment,
            });
            let _ = reply.send(res);
        }
        Gamma5WorkerCommand::SandboxActive { reply } => {
            let _ = reply.send(core.sandbox_active());
        }
        Gamma5WorkerCommand::SandboxStatus { reply } => {
            let _ = reply.send(core.sandbox_status());
        }
        Gamma5WorkerCommand::EnterSandboxMode { reply } => {
            let _ = reply.send(core.enter_sandbox_mode());
        }
        Gamma5WorkerCommand::ExitSandboxMode { reply } => {
            let _ = reply.send(core.exit_sandbox_mode());
        }
        Gamma5WorkerCommand::SandboxRecordTrainingSale {
            requested,
            cash_received_minor,
            reply,
        } => {
            let _ = reply.send(core.sandbox_record_training_sale(&requested, cash_received_minor));
        }
        Gamma5WorkerCommand::SandboxBuildPickingSlips { req, reply } => {
            let res = core.sandbox_build_picking_slips(PickingSlipInput {
                ticket_id: req.ticket_id,
                sale_id: req.sale_id,
                store_name: req.store_name,
                status: req.status,
                items: req.items,
                qr_commitment: &req.qr_commitment,
                print_copy_counts: &req.print_copy_counts,
            });
            let _ = reply.send(res);
        }
        Gamma5WorkerCommand::ExecutePhoneRescue { req, reply } => {
            let res = core.execute_phone_rescue(PhoneRescueRequest {
                catalog_snapshot_rkyv: &req.catalog_snapshot_rkyv,
                roster_snapshot: &req.roster_snapshot,
                trusted_server_roster_pub: &req.trusted_server_roster_pub,
                expected_tenant_id: req.expected_tenant_id,
                has_unsynced_local_parked_carts_hint: req.has_unsynced_local_parked_carts_hint,
            });
            let _ = reply.send(res);
        }
    }
}

impl ClientEngineHandle {
    async fn send_gamma5<R>(
        &self,
        make: impl FnOnce(oneshot::Sender<Result<R, ClientEngineError>>) -> Gamma5WorkerCommand,
    ) -> Result<R, ClientEngineError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.send_worker_message(WorkerMessage::Gamma5(Box::new(make(reply_tx))))?;
        reply_rx
            .await
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?
    }

    pub async fn create_fulfillment_ticket(
        &self,
        input: NewFulfillmentTicket,
    ) -> Result<(), ClientEngineError> {
        self.send_gamma5(|reply| Gamma5WorkerCommand::CreateFulfillmentTicket { input, reply })
            .await
    }

    pub async fn load_fulfillment_ticket(
        &self,
        ticket_id: [u8; UUID_LEN],
    ) -> Result<Option<StoredFulfillmentTicket>, ClientEngineError> {
        self.send_gamma5(|reply| Gamma5WorkerCommand::LoadFulfillmentTicket { ticket_id, reply })
            .await
    }

    pub async fn record_fulfillment_handover(
        &self,
        event: NewHandoverEvent,
    ) -> Result<HandoverRecordOutcome, ClientEngineError> {
        self.send_gamma5(|reply| Gamma5WorkerCommand::RecordFulfillmentHandover { event, reply })
            .await
    }

    pub async fn print_fulfillment_picking_slip(
        &self,
        req: OwnedPrintPickingSlipRequest,
    ) -> Result<Vec<ZonePickingSlipView>, ClientEngineError> {
        self.send_gamma5(|reply| Gamma5WorkerCommand::PrintPickingSlip { req, reply })
            .await
    }

    pub async fn sandbox_active(&self) -> Result<bool, ClientEngineError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.send_worker_message(WorkerMessage::Gamma5(Box::new(
            Gamma5WorkerCommand::SandboxActive { reply: reply_tx },
        )))?;
        reply_rx
            .await
            .map_err(|_| ClientEngineError::WorkerChannelClosed)
    }

    pub async fn enter_sandbox_mode(&self) -> Result<usize, ClientEngineError> {
        self.send_gamma5(|reply| Gamma5WorkerCommand::EnterSandboxMode { reply })
            .await
    }

    pub async fn exit_sandbox_mode(&self) -> Result<bool, ClientEngineError> {
        self.send_gamma5(|reply| Gamma5WorkerCommand::ExitSandboxMode { reply })
            .await
    }

    pub fn sandbox_active_blocking(&self) -> Result<bool, ClientEngineError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.send_worker_message(WorkerMessage::Gamma5(Box::new(
            Gamma5WorkerCommand::SandboxActive { reply: reply_tx },
        )))?;
        reply_rx
            .blocking_recv()
            .map_err(|_| ClientEngineError::WorkerChannelClosed)
    }

    pub fn sandbox_status_blocking(&self) -> Result<Option<(usize, usize)>, ClientEngineError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.send_worker_message(WorkerMessage::Gamma5(Box::new(
            Gamma5WorkerCommand::SandboxStatus { reply: reply_tx },
        )))?;
        reply_rx
            .blocking_recv()
            .map_err(|_| ClientEngineError::WorkerChannelClosed)
    }

    pub fn enter_sandbox_mode_blocking(&self) -> Result<usize, ClientEngineError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.send_worker_message(WorkerMessage::Gamma5(Box::new(
            Gamma5WorkerCommand::EnterSandboxMode { reply: reply_tx },
        )))?;
        reply_rx
            .blocking_recv()
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?
    }

    pub fn exit_sandbox_mode_blocking(&self) -> Result<bool, ClientEngineError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.send_worker_message(WorkerMessage::Gamma5(Box::new(
            Gamma5WorkerCommand::ExitSandboxMode { reply: reply_tx },
        )))?;
        reply_rx
            .blocking_recv()
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?
    }

    pub fn sandbox_record_training_sale_blocking(
        &self,
        requested: Vec<(ItemId, u64)>,
        cash_received_minor: i64,
    ) -> Result<ReceiptViewState, ClientEngineError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.send_worker_message(WorkerMessage::Gamma5(Box::new(
            Gamma5WorkerCommand::SandboxRecordTrainingSale {
                requested,
                cash_received_minor,
                reply: reply_tx,
            },
        )))?;
        reply_rx
            .blocking_recv()
            .map_err(|_| ClientEngineError::WorkerChannelClosed)?
    }

    pub async fn sandbox_record_training_sale(
        &self,
        requested: Vec<(ItemId, u64)>,
        cash_received_minor: i64,
    ) -> Result<ReceiptViewState, ClientEngineError> {
        self.send_gamma5(|reply| Gamma5WorkerCommand::SandboxRecordTrainingSale {
            requested,
            cash_received_minor,
            reply,
        })
        .await
    }

    pub async fn sandbox_build_picking_slips(
        &self,
        req: OwnedSandboxPickingSlipRequest,
    ) -> Result<Vec<ZonePickingSlipView>, ClientEngineError> {
        self.send_gamma5(|reply| Gamma5WorkerCommand::SandboxBuildPickingSlips { req, reply })
            .await
    }

    pub async fn execute_phone_rescue(
        &self,
        req: OwnedPhoneRescueRequest,
    ) -> Result<PhoneRescueReport, ClientEngineError> {
        self.send_gamma5(|reply| Gamma5WorkerCommand::ExecutePhoneRescue { req, reply })
            .await
    }
}
