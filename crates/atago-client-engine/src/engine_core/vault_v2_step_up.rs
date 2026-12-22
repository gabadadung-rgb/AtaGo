//! Ephemeral multi-actor step-up V2 (`ADR-0182`, RFC §7.6).
//!
//! Unwraps only the supervisor's 32-byte Ed25519 signing seed inside a locked scratch page,
//! immediately drops any owner/main DEK bytes and calls `zeroize_and_unlock()`, executes the
//! step-up action with the temporary signer, and drops it. Never opens `owner_vault.db` and
//! never elevates `active_session` to `Session<Owner>`.

use std::fmt;

use atago_core::constants::UUID_LEN;
use atago_core::ids::{ActorId, EventId, ItemId};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::ppob_common::PpobRefundMethod;
use atago_core::shift_cash_common::TreasuryAccount;
use atago_core::signer::{DeviceSignerPort, SoftwareEd25519ActorSigner};
use atago_core::vault_v2::error::VaultV2Error;
use atago_core::vault_v2::keyring_codec::decode_keyring;
use atago_core::vault_v2::ports::KeyringV2StorePort;
use atago_core::vault_v2::types::{ActorId as V2ActorId, RoleClass, SlotStatus, VaultKeyringV2};
use atago_vault_store::vault_v2_store::FileKeyringV2Store;
use zeroize::Zeroizing;

use super::ClientEngineCore;
use crate::error::ClientEngineError;
use crate::ppob_types::{PpobDepositTopupRequest, PpobRefundRequest};
use crate::types::{EngineEvent, StepUpApproverCredentials, TimeSource};

/// Step-up PPOB refund payload without caller-supplied signer credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct PpobRefundV2Input {
    pub location_id: [u8; UUID_LEN],
    pub sale_event_id: [u8; UUID_LEN],
    pub intent_id: [u8; UUID_LEN],
    pub product_code: String,
    pub product_name: String,
    pub customer_target_masked: String,
    pub refund_method: PpobRefundMethod,
    pub refund_minor: u64,
    pub note: String,
}

impl fmt::Debug for PpobRefundV2Input {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PpobRefundV2Input")
            .field("location_id", &self.location_id)
            .field("sale_event_id", &self.sale_event_id)
            .field("intent_id", &self.intent_id)
            .field("product_code", &self.product_code)
            .field("refund_method", &self.refund_method)
            .field("refund_minor", &self.refund_minor)
            .finish()
    }
}

/// Step-up PPOB deposit top-up payload without caller-supplied signer credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct PpobDepositTopupV2Input {
    pub location_id: [u8; UUID_LEN],
    pub topup_id: [u8; UUID_LEN],
    pub source_account: TreasuryAccount,
    pub amount_minor: u64,
    pub external_ref: String,
    pub note: String,
}

impl fmt::Debug for PpobDepositTopupV2Input {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PpobDepositTopupV2Input")
            .field("location_id", &self.location_id)
            .field("topup_id", &self.topup_id)
            .field("source_account", &self.source_account)
            .field("amount_minor", &self.amount_minor)
            .finish()
    }
}

/// Action protected by ephemeral V2 supervisor step-up PIN verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepUpV2Action {
    UpdateCatalogPrice {
        item_id: ItemId,
        selling_price_minor: Option<i64>,
        is_active: Option<bool>,
    },
    VoidSale {
        parent_event_id: EventId,
    },
    ResignRecoveryEvent {
        original_event_id: EventId,
    },
    RecordPpobRefund(Box<PpobRefundV2Input>),
    RecordPpobDepositTopup(Box<PpobDepositTopupV2Input>),
}

/// Request carrying supervisor PIN (zeroized) and the guarded V2 action.
pub struct StepUpWithPinV2Request {
    pub approver_actor_id: Option<ActorId>,
    pub pin: Zeroizing<Vec<u8>>,
    pub allow_owner_fallback: bool,
    /// When `Some`, automatic selection (when `approver_actor_id` is `None`) only
    /// considers `Cashier` slots whose `actor_id` is listed here (excluding the active actor).
    pub allowed_supervisor_actor_ids: Option<Vec<ActorId>>,
    pub action: StepUpV2Action,
}

impl fmt::Debug for StepUpWithPinV2Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StepUpWithPinV2Request")
            .field("approver_actor_id", &self.approver_actor_id)
            .field("pin", &"<redacted>")
            .field("allow_owner_fallback", &self.allow_owner_fallback)
            .field(
                "allowed_supervisor_actor_ids",
                &self.allowed_supervisor_actor_ids.as_ref().map(|v| v.len()),
            )
            .field("action", &self.action)
            .finish()
    }
}

fn select_supervisor_slot(
    keyring: &VaultKeyringV2,
    active_actor_id: ActorId,
    requested: Option<ActorId>,
    allow_owner_fallback: bool,
    allowed_supervisors: Option<&[ActorId]>,
) -> Result<(V2ActorId, RoleClass), ClientEngineError> {
    if let Some(target_id) = requested {
        if target_id == active_actor_id {
            return Err(ClientEngineError::ApproverSameAsActor);
        }
        let target_v2 = V2ActorId(*target_id.as_bytes());
        let slot = keyring
            .slots
            .iter()
            .find(|s| s.actor_id == target_v2 && s.status == SlotStatus::Active)
            .ok_or(ClientEngineError::SupervisorSlotNotEnrolled)?;
        return Ok((slot.actor_id, slot.role));
    }
    let active_v2 = V2ActorId(*active_actor_id.as_bytes());
    if let Some(cashier) = keyring.slots.iter().find(|s| {
        s.status == SlotStatus::Active
            && s.role == RoleClass::Cashier
            && s.actor_id != active_v2
            && match allowed_supervisors {
                Some(list) => list.contains(&ActorId::from_bytes(s.actor_id.0)),
                None => true,
            }
    }) {
        return Ok((cashier.actor_id, cashier.role));
    }
    if allow_owner_fallback {
        if let Some(owner) = keyring.slots.iter().find(|s| {
            s.status == SlotStatus::Active && s.role == RoleClass::Owner && s.actor_id != active_v2
        }) {
            return Ok((owner.actor_id, owner.role));
        }
    }
    Err(ClientEngineError::SupervisorSlotNotEnrolled)
}

fn into_refund_request(
    input: PpobRefundV2Input,
    approver: StepUpApproverCredentials,
) -> PpobRefundRequest {
    PpobRefundRequest {
        location_id: input.location_id,
        sale_event_id: input.sale_event_id,
        intent_id: input.intent_id,
        product_code: input.product_code,
        product_name: input.product_name,
        customer_target_masked: input.customer_target_masked,
        refund_method: input.refund_method,
        refund_minor: input.refund_minor,
        note: input.note,
        approver,
    }
}

fn into_topup_request(
    input: PpobDepositTopupV2Input,
    approver: StepUpApproverCredentials,
) -> PpobDepositTopupRequest {
    PpobDepositTopupRequest {
        location_id: input.location_id,
        topup_id: input.topup_id,
        source_account: input.source_account,
        amount_minor: input.amount_minor,
        external_ref: input.external_ref,
        note: input.note,
        approver,
    }
}

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    fn load_keyring_for_step_up(&self) -> Result<VaultKeyringV2, ClientEngineError> {
        let dir = self.vault_v2_dir();
        let store = FileKeyringV2Store::new(&dir);
        let bytes = store
            .load_bytes()
            .map_err(|_| ClientEngineError::VaultV2(VaultV2Error::PortFailure))?
            .ok_or(ClientEngineError::VaultNotProvisioned)?;
        let secret = self.secret_port.device_secret()?;
        Ok(decode_keyring(&bytes, &secret)?)
    }

    /// Executes one step-up protected action by temporarily unwrapping the supervisor's
    /// Ed25519 signing seed only, never opening `owner_vault.db` or elevating the session.
    pub fn dispatch_step_up_with_pin_v2(
        &mut self,
        req: StepUpWithPinV2Request,
    ) -> Result<super::DispatchOutput, (ClientEngineError, Vec<EngineEvent>)> {
        let mut events = Vec::new();
        if let Some(lock_evt) = self.poll_lock_state() {
            events.push(lock_evt);
            return Err((ClientEngineError::VaultLocked, events));
        }
        let res = self.run_step_up_v2_inner(req, &mut events);
        match res {
            Ok(()) => {
                let state = self.build_view_state();
                events.push(EngineEvent::StateUpdated(state.clone()));
                Ok(super::DispatchOutput { state, events })
            }
            Err(err) => {
                self.blackbox_note_command_error(&err);
                if let Some(lock_evt) = self.poll_lock_state() {
                    events.push(lock_evt);
                }
                Err((err, events))
            }
        }
    }

    fn run_step_up_v2_inner(
        &mut self,
        req: StepUpWithPinV2Request,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(), ClientEngineError> {
        let active_actor = self
            .active_session
            .as_ref()
            .map(super::ActiveSession::actor_id)
            .ok_or(ClientEngineError::VaultLocked)?;
        let keyring = self.load_keyring_for_step_up()?;
        let (target_v2, role) = select_supervisor_slot(
            &keyring,
            active_actor,
            req.approver_actor_id,
            req.allow_owner_fallback,
            req.allowed_supervisor_actor_ids.as_deref(),
        )?;
        let expect_owner = role == RoleClass::Owner;
        let (split, _level) =
            self.execute_pin_gate_scratch(target_v2, &req.pin, expect_owner, events)?;
        let approver_actor_id = ActorId::from_bytes(target_v2.0);
        let approver_seed = split.actor_seed;
        drop(split.dek_main);
        drop(split.dek_owner);
        let signer = SoftwareEd25519ActorSigner::new(approver_actor_id, approver_seed);
        let approver = StepUpApproverCredentials { signer };
        self.apply_step_up_v2_action(req.action, approver, events)
    }

    fn apply_step_up_v2_action(
        &mut self,
        action: StepUpV2Action,
        approver: StepUpApproverCredentials,
        events: &mut Vec<EngineEvent>,
    ) -> Result<(), ClientEngineError> {
        match action {
            StepUpV2Action::UpdateCatalogPrice {
                item_id,
                selling_price_minor,
                is_active,
            } => {
                self.handle_update_catalog_price(item_id, selling_price_minor, is_active, approver)
            }
            StepUpV2Action::VoidSale { parent_event_id } => {
                self.handle_void_sale(parent_event_id, approver, events)
            }
            StepUpV2Action::ResignRecoveryEvent { original_event_id } => {
                self.handle_resign_recovery(original_event_id, Some(approver))
            }
            StepUpV2Action::RecordPpobRefund(input) => {
                self.handle_record_ppob_refund(into_refund_request(*input, approver), events)
            }
            StepUpV2Action::RecordPpobDepositTopup(input) => {
                self.handle_record_ppob_deposit_topup(into_topup_request(*input, approver))
            }
        }
    }
}
