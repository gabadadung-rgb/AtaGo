//! Engine wiring for fulfillment tickets, `OwnerPaymentVerificationInbox`, Owner-only
//! Ed25519 release (`ATAGO_FULFILLMENT_RELEASE_V1:`), append-only handovers, and persistent
//! `[SALINAN #N]` picking slip printing (`ADR-0174` P3/P4/S4, `RFC 12B-5` P3/P4/S4).

use atago_core::constants::{ED25519_PUBKEY_LEN, UUID_LEN};
use atago_core::error::DomainError;
use atago_core::fulfillment::{
    FulfillmentReleaseExpectation, FulfillmentReleaseProof, FulfillmentStatus, PrintCopyCounter,
    ReceiptQrCommitment,
};
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::DeviceSignerPort;
use atago_vault_sql::fulfillment_types::{
    HandoverRecordOutcome, NewFulfillmentTicket, NewHandoverEvent, StoredFulfillmentTicket,
};

use super::{ActiveSession, ClientEngineCore};
use crate::error::ClientEngineError;
use crate::fulfillment_guard::authorize_fulfillment_release;
use crate::owner_payment_inbox::{
    OwnerPaymentVerificationInbox, OwnerPaymentVerificationItem, MAX_OWNER_PAYMENT_INBOX_ITEMS,
};
use crate::picking_slip::{
    build_zone_split_picking_slips, PickingSlipInput, PickingSlipItemInput, ZonePickingSlipView,
};
use crate::types::TimeSource;

/// Inputs for persistently incrementing `[SALINAN #N]` and printing zone-split picking slips.
#[derive(Debug, Clone)]
pub struct PrintPickingSlipRequest<'a> {
    pub ticket_id: [u8; UUID_LEN],
    pub sale_id: [u8; UUID_LEN],
    pub store_name: String,
    pub items: Vec<PickingSlipItemInput>,
    pub qr_commitment: &'a ReceiptQrCommitment,
}

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    /// Creates a new fulfillment ticket in `vault.db` (Zero-HPP, zero PII).
    pub fn create_fulfillment_ticket(
        &mut self,
        input: &NewFulfillmentTicket,
    ) -> Result<(), ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        guard.create_fulfillment_ticket(&mut session, now, input)?;
        self.touch_unlocked(now)
    }

    /// Loads one fulfillment ticket from `vault.db`.
    pub fn load_fulfillment_ticket(
        &self,
        ticket_id: &[u8; UUID_LEN],
    ) -> Result<Option<StoredFulfillmentTicket>, ClientEngineError> {
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        Ok(guard.load_fulfillment_ticket(&self.config.tenant_id, ticket_id)?)
    }

    /// Records one append-only handover event atomically inside `vault.db` (never touches
    /// `owner_vault.db`). Over-collection sets `over_collected = true` and writes an `OVERSELL`
    /// trigger to `review_inbox_triggers`.
    pub fn record_fulfillment_handover(
        &mut self,
        event: &NewHandoverEvent,
    ) -> Result<HandoverRecordOutcome, ClientEngineError> {
        if event.tenant_id != self.config.tenant_id {
            return Err(ClientEngineError::Domain(DomainError::InvalidPosPayload));
        }
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        let outcome = guard.record_handover_event_atomic(&mut session, now, event)?;
        self.touch_unlocked(now)?;
        Ok(outcome)
    }

    /// Lists all `AwaitingPaymentCheck` tickets exclusively for `Session<Owner>`.
    ///
    /// Fails closed on `Session<Cashier>` and locked sessions.
    pub fn owner_payment_verification_inbox(
        &mut self,
    ) -> Result<OwnerPaymentVerificationInbox, ClientEngineError> {
        let (now, _) = self.require_owner_actor_unlocked()?;
        let guard = self.guard.as_ref().ok_or(ClientEngineError::VaultLocked)?;
        let rows = guard.list_fulfillment_tickets_by_status(
            &self.config.tenant_id,
            FulfillmentStatus::AwaitingPaymentCheck,
            MAX_OWNER_PAYMENT_INBOX_ITEMS,
        )?;
        let items = rows
            .into_iter()
            .map(|t| OwnerPaymentVerificationItem {
                ticket_id: t.ticket_id,
                sale_id: t.sale_id,
                parked_cart_id: t.parked_cart_id,
                qty_ordered_scaled: t.qty_ordered_scaled,
                created_at_us: t.created_at_us,
                updated_at_us: t.updated_at_us,
            })
            .collect();
        self.touch_unlocked(now)?;
        Ok(OwnerPaymentVerificationInbox { items })
    }

    /// Releases `AwaitingPaymentCheck -> PendingPickup` exclusively via `Session<Owner>` and a
    /// strict Ed25519 `ATAGO_FULFILLMENT_RELEASE_V1:` proof bound to the Owner's `ActorId`.
    ///
    /// Fails closed on `Session<Cashier>`, locked vault, wrong actor, or invalid signature.
    pub fn owner_release_fulfillment_ticket(
        &mut self,
        proof: &FulfillmentReleaseProof,
        owner_pubkey: &[u8; ED25519_PUBKEY_LEN],
    ) -> Result<StoredFulfillmentTicket, ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let expected = FulfillmentReleaseExpectation {
            tenant_id: &self.config.tenant_id,
            ticket_id: &proof.ticket_id,
            sale_id: &proof.sale_id,
            owner_pubkey,
        };
        let verified = match self.active_session.as_ref() {
            Some(ActiveSession::Owner(owner_session)) => {
                authorize_fulfillment_release(owner_session, proof, &expected)?
            }
            Some(ActiveSession::Cashier(_)) => return Err(ClientEngineError::OwnerRoleRequired),
            None => return Err(ClientEngineError::VaultLocked),
        };
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        let updated =
            guard.release_fulfillment_ticket(&mut session, now, verified.proof(), owner_pubkey)?;
        self.touch_unlocked(now)?;
        Ok(updated)
    }

    /// Persistently increments the local device `PrintCopyCounter` FIRST, then renders the
    /// zone-split 32-column picking slips stamped with `[SALINAN #N]` when `total >= 2`.
    pub fn print_fulfillment_picking_slip(
        &mut self,
        req: PrintPickingSlipRequest<'_>,
    ) -> Result<Vec<ZonePickingSlipView>, ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let now_us = self.require_non_negative_unix_micros()?;
        let device_id = *self.config.device_id.as_bytes();
        let tenant_id = self.config.tenant_id;
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        let _total = guard.increment_print_copy(
            &mut session,
            now,
            &tenant_id,
            &req.ticket_id,
            device_id,
            now_us,
        )?;
        let ticket = guard
            .load_fulfillment_ticket(&tenant_id, &req.ticket_id)?
            .ok_or(ClientEngineError::Domain(DomainError::InvalidPosPayload))?;
        let slips = build_zone_split_picking_slips(PickingSlipInput {
            ticket_id: req.ticket_id,
            sale_id: req.sale_id,
            store_name: req.store_name,
            status: ticket.status,
            items: req.items,
            qr_commitment: req.qr_commitment,
            print_copy_counts: &ticket.print_copy_counts,
        })?;
        self.touch_unlocked(now)?;
        Ok(slips)
    }

    /// Merges a peer's `print_copy_counts` G-Counter (`max` per device) into `vault.db`.
    pub fn merge_fulfillment_print_copy_counts(
        &mut self,
        ticket_id: &[u8; UUID_LEN],
        peer: &PrintCopyCounter,
    ) -> Result<u64, ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let now_us = self.require_non_negative_unix_micros()?;
        let tenant_id = self.config.tenant_id;
        let guard = self.guard.as_mut().ok_or(ClientEngineError::VaultLocked)?;
        let mut session = super::vault_v2_session::make_active_vault_session(
            &mut self.v2_idle_tracker,
            &self.key_page,
            &mut self.vault,
        );
        let total = guard.merge_print_copy_counts(
            &mut session,
            now,
            &tenant_id,
            ticket_id,
            peer,
            now_us,
        )?;
        self.touch_unlocked(now)?;
        Ok(total)
    }
}
