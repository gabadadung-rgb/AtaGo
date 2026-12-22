//! `GuardedDb` atomic `BEGIN IMMEDIATE` accessors for `fulfillment_tickets` and
//! `fulfillment_handover_events` (`ADR-0174` P3/P4, `RFC 12B-5` P3/P4).

use atago_core::constants::{ED25519_PUBKEY_LEN, UUID_LEN};
use atago_core::error::DomainError;
use atago_core::fulfillment::{FulfillmentReleaseProof, FulfillmentStatus, PrintCopyCounter};
use atago_core::idle_lock::MonotonicMicros;
use atago_core::signer::{ActorSignerPort, DeviceMldsaSignerPort};
use atago_core::vault_unlock::VaultSessionPort;
use rusqlite::{Transaction, TransactionBehavior};

use super::GuardedDb;
use crate::fulfillment_queries::list_fulfillment_tickets_by_status_in_conn;
use crate::fulfillment_store::{
    create_fulfillment_ticket_in_conn, increment_print_copy_in_conn, list_handover_events_in_conn,
    load_fulfillment_ticket_in_conn, merge_print_copy_counts_in_conn,
    record_handover_event_in_conn, release_fulfillment_ticket_in_conn, HandoverRecordOutcome,
    NewFulfillmentTicket, NewHandoverEvent, StoredFulfillmentTicket, StoredHandoverEvent,
};
use crate::map_statement_error;

impl<A: ActorSignerPort, M: DeviceMldsaSignerPort> GuardedDb<A, M> {
    /// Creates one new fulfillment ticket inside a `BEGIN IMMEDIATE` transaction.
    pub fn create_fulfillment_ticket<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        input: &NewFulfillmentTicket,
    ) -> Result<(), DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
            .map_err(map_statement_error)?;
        create_fulfillment_ticket_in_conn(&tx, input)?;
        tx.commit().map_err(map_statement_error)
    }

    /// Loads one fulfillment ticket by `(tenant_id, ticket_id)`.
    pub fn load_fulfillment_ticket(
        &self,
        tenant_id: &[u8; UUID_LEN],
        ticket_id: &[u8; UUID_LEN],
    ) -> Result<Option<StoredFulfillmentTicket>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        load_fulfillment_ticket_in_conn(&db.conn, tenant_id, ticket_id)
    }

    /// Releases an `AwaitingPaymentCheck` ticket to `PendingPickup` in one `BEGIN IMMEDIATE`
    /// transaction after verifying the Owner Ed25519 proof strictly (`verify_strict`).
    pub fn release_fulfillment_ticket<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        proof: &FulfillmentReleaseProof,
        owner_pubkey: &[u8; ED25519_PUBKEY_LEN],
    ) -> Result<StoredFulfillmentTicket, DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
            .map_err(map_statement_error)?;
        let updated = release_fulfillment_ticket_in_conn(&tx, proof, owner_pubkey)?;
        tx.commit().map_err(map_statement_error)?;
        Ok(updated)
    }

    /// Atomically appends one handover event, recomputes `SUM(qty_delta_scaled)`, updates
    /// `fulfillment_tickets`, and writes `review_inbox_triggers` (`OVERSELL`) if over-collected.
    pub fn record_handover_event_atomic<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        event: &NewHandoverEvent,
    ) -> Result<HandoverRecordOutcome, DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
            .map_err(map_statement_error)?;
        let outcome = record_handover_event_in_conn(&tx, event)?;
        tx.commit().map_err(map_statement_error)?;
        Ok(outcome)
    }

    /// Lists append-only handover events for a ticket, oldest first.
    pub fn list_handover_events(
        &self,
        tenant_id: &[u8; UUID_LEN],
        ticket_id: &[u8; UUID_LEN],
    ) -> Result<Vec<StoredHandoverEvent>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        list_handover_events_in_conn(&db.conn, tenant_id, ticket_id)
    }

    /// Increments the local device print copy G-Counter inside `BEGIN IMMEDIATE`.
    pub fn increment_print_copy<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        tenant_id: &[u8; UUID_LEN],
        ticket_id: &[u8; UUID_LEN],
        device_id: [u8; UUID_LEN],
        now_us: i64,
    ) -> Result<u64, DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
            .map_err(map_statement_error)?;
        let total = increment_print_copy_in_conn(&tx, tenant_id, ticket_id, device_id, now_us)?;
        tx.commit().map_err(map_statement_error)?;
        Ok(total)
    }

    /// Merges a peer's `print_copy_counts` G-Counter inside `BEGIN IMMEDIATE`.
    pub fn merge_print_copy_counts<V: VaultSessionPort>(
        &mut self,
        session: &mut V,
        now: MonotonicMicros,
        tenant_id: &[u8; UUID_LEN],
        ticket_id: &[u8; UUID_LEN],
        peer: &PrintCopyCounter,
        now_us: i64,
    ) -> Result<u64, DomainError> {
        let db = self.ensure_unlocked_db_mut(session, now)?;
        let tx = Transaction::new_unchecked(&db.conn, TransactionBehavior::Immediate)
            .map_err(map_statement_error)?;
        let total = merge_print_copy_counts_in_conn(&tx, tenant_id, ticket_id, peer, now_us)?;
        tx.commit().map_err(map_statement_error)?;
        Ok(total)
    }

    /// Lists fulfillment tickets in `status`, oldest `updated_at_us` first (bounded).
    pub fn list_fulfillment_tickets_by_status(
        &self,
        tenant_id: &[u8; UUID_LEN],
        status: FulfillmentStatus,
        limit: usize,
    ) -> Result<Vec<StoredFulfillmentTicket>, DomainError> {
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        list_fulfillment_tickets_by_status_in_conn(&db.conn, tenant_id, status, limit)
    }
}
