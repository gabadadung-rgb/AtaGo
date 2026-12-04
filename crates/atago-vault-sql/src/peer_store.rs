//! Storing verified LAN peer events in `peer_replicated_events` (ADR-0142 decision 4).
//!
//! This module only stores. Signature, chain, and device-status checks happen before this call
//! (Fase 12A Tahap B). It never touches `local_events` or this device's own chain.

use crate::{map_statement_error, LocalDb};
use atago_core::error::DomainError;
use atago_core::ids::{DeviceId, EventId};
use rusqlite::params;

/// Answer of a peer event store attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerEventStoreOutcome {
    /// The `(device_id, event_id)` pair was new and is now stored.
    Inserted,
    /// The pair was already stored; nothing changed.
    AlreadyPresent,
}

/// One verified peer event to keep.
#[derive(Debug, Clone)]
pub struct PeerEventInput<'a> {
    pub device_id: DeviceId,
    pub event_id: EventId,
    pub occurred_at_micros: i64,
    pub envelope_cbor: &'a [u8],
    pub received_at_micros: i64,
    pub clock_warning: bool,
}

pub(crate) fn store_peer_event(
    db: &LocalDb,
    input: &PeerEventInput<'_>,
) -> Result<PeerEventStoreOutcome, DomainError> {
    if input.occurred_at_micros < 0 || input.received_at_micros < 0 {
        return Err(DomainError::InvalidTimestamp);
    }
    if input.envelope_cbor.is_empty() {
        return Err(DomainError::MalformedCbor);
    }
    let changed = db
        .conn
        .execute(
            "INSERT OR IGNORE INTO peer_replicated_events \
             (device_id, event_id, occurred_at, envelope_cbor, received_at, clock_warning) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                input.device_id.as_bytes().as_slice(),
                input.event_id.as_bytes().as_slice(),
                input.occurred_at_micros,
                input.envelope_cbor,
                input.received_at_micros,
                i64::from(input.clock_warning),
            ],
        )
        .map_err(map_statement_error)?;
    if changed == 1 {
        Ok(PeerEventStoreOutcome::Inserted)
    } else {
        Ok(PeerEventStoreOutcome::AlreadyPresent)
    }
}
