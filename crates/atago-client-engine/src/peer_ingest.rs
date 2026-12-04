//! Receives one verified peer envelope: reads it, applies the Bounded Peer HLC rule, and stores
//! it atomically (ADR-0142, RFC lan-p2p-bounded-hlc-contract section 3).
//!
//! The caller MUST have verified signatures, device chain, and ACTIVE device status first
//! (Fase 12A Tahap B3). This module does none of that. Event fields are always read from the
//! envelope itself, never from the caller, so the stored row cannot disagree with its envelope.

use crate::peer_envelope::{parse_peer_envelope, PeerEnvelopeError};
use crate::peer_hlc::{evaluate_peer_occurred_at, PeerHlcDecision, PeerHlcError};
use crate::types::{SessionServerAnchor, TimeSource};
use atago_core::error::DomainError;
use atago_core::signer::{ActorSignerPort, DeviceMldsaSignerPort};
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::peer_store::{PeerClockEffect, PeerEventInput, PeerEventStoreOutcome};
use std::fmt;

/// Clock readings the peer HLC rule needs, sampled once per event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerClockInputs {
    pub physical_now_us: i64,
    pub trusted_anchor_us: Option<i64>,
}

impl PeerClockInputs {
    /// Samples the physical clock and, when present, the active server anchor.
    pub fn sample<T: TimeSource>(time: &T, anchor: Option<&SessionServerAnchor>) -> Self {
        let mono_us = time.now_monotonic_micros();
        Self {
            physical_now_us: time.now_unix_micros(),
            trusted_anchor_us: anchor.and_then(|a| a.trusted_anchor_us(mono_us)),
        }
    }
}

/// What to store and how the local clock should react.
#[derive(Debug, Clone)]
pub struct PeerIngestPlan<'a> {
    pub input: PeerEventInput<'a>,
    pub effect: PeerClockEffect,
}

/// Answer of one peer ingest attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerIngestOutcome {
    Inserted,
    /// Stored, but the peer clock is too far ahead: local clock untouched.
    InsertedWithClockWarning,
    AlreadyPresent,
    ConflictingEventId,
    OwnDeviceEvent,
}

/// Structured failures (fail-closed): nothing is stored when one of these is returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerIngestError {
    Envelope(PeerEnvelopeError),
    Clock(PeerHlcError),
    Store(DomainError),
}

impl fmt::Display for PeerIngestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Envelope(inner) => inner.fmt(f),
            Self::Clock(inner) => inner.fmt(f),
            Self::Store(_) => f.write_str(
                "Data rekan belum bisa disimpan saat ini. Buka kunci perangkat lalu coba lagi.",
            ),
        }
    }
}

impl std::error::Error for PeerIngestError {}

/// Pure planning step: envelope bytes + clock state -> what to store and the clock effect.
pub fn plan_peer_ingest<'a>(
    envelope_cbor: &'a [u8],
    received_at_us: i64,
    last_local_us: Option<i64>,
    clock: PeerClockInputs,
) -> Result<PeerIngestPlan<'a>, PeerIngestError> {
    let fields = parse_peer_envelope(envelope_cbor).map_err(PeerIngestError::Envelope)?;
    let decision = evaluate_peer_occurred_at(
        fields.occurred_at_us,
        last_local_us,
        clock.physical_now_us,
        clock.trusted_anchor_us,
    )
    .map_err(PeerIngestError::Clock)?;
    let (effect, clock_warning) = match decision {
        PeerHlcDecision::Advance(_) => (PeerClockEffect::AdvanceToEventTime, false),
        PeerHlcDecision::KeepLocal => (PeerClockEffect::Hold, false),
        PeerHlcDecision::PeerClockAheadWarning => (PeerClockEffect::Hold, true),
    };
    Ok(PeerIngestPlan {
        input: PeerEventInput {
            device_id: fields.device_id,
            event_id: fields.event_id,
            occurred_at_micros: fields.occurred_at_us,
            envelope_cbor,
            received_at_micros: received_at_us,
            clock_warning,
        },
        effect,
    })
}

fn to_outcome(stored: PeerEventStoreOutcome, clock_warning: bool) -> PeerIngestOutcome {
    match stored {
        PeerEventStoreOutcome::Inserted if clock_warning => {
            PeerIngestOutcome::InsertedWithClockWarning
        }
        PeerEventStoreOutcome::Inserted => PeerIngestOutcome::Inserted,
        PeerEventStoreOutcome::AlreadyPresent => PeerIngestOutcome::AlreadyPresent,
        PeerEventStoreOutcome::ConflictingEventId | PeerEventStoreOutcome::EquivocatingEvent => {
            PeerIngestOutcome::ConflictingEventId
        }
        PeerEventStoreOutcome::OwnDeviceEvent => PeerIngestOutcome::OwnDeviceEvent,
    }
}

/// Reads the local clock, plans, and stores the event (and any clock advance) atomically.
pub fn ingest_peer_event<A: ActorSignerPort, M: DeviceMldsaSignerPort>(
    guard: &GuardedDb<A, M>,
    envelope_cbor: &[u8],
    received_at_us: i64,
    clock: PeerClockInputs,
) -> Result<PeerIngestOutcome, PeerIngestError> {
    let last_local_us = guard
        .last_local_occurred_at()
        .map_err(PeerIngestError::Store)?;
    let plan = plan_peer_ingest(envelope_cbor, received_at_us, last_local_us, clock)?;
    let stored = guard
        .store_peer_event_with_clock(&plan.input, plan.effect)
        .map_err(PeerIngestError::Store)?;
    Ok(to_outcome(stored, plan.input.clock_warning))
}
