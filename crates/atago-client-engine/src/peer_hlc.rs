//! Bounded Peer HLC evaluation for LAN P2P sync (`lan-p2p-bounded-hlc-contract.md` section 3,
//! ADR-0142).
//!
//! Pure functions only: no I/O, no hidden clock, and no change to `atago_core::admit()`.

use std::fmt;

/// Maximum accepted distance between a peer `occurred_at` and the trusted local reference
/// (`5 minutes`, leaving `10 minutes` of safety below the `15 minutes` limit of `admit()` `#9`).
pub const LAN_PEER_DRIFT_BOUND_MICROS: i64 = 300_000_000;

/// Neutral, no-blame warning shown when a peer clock looks too far ahead.
pub const PEER_CLOCK_AHEAD_WARNING_MESSAGE: &str =
    "Jam perangkat rekan menyimpang lebih dari 5 menit. Data rekan tetap disimpan, tetapi jam perangkat ini tidak diubah.";

/// Outcome of evaluating a verified peer `occurred_at` against the local clock state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerHlcDecision {
    /// Peer time is plausible and newer: set `last_local_occurred_at` to this value.
    Advance(i64),
    /// Peer time is plausible but not newer: leave the local clock state untouched.
    KeepLocal,
    /// Peer clock is too far ahead: store the event only, never advance the local clock.
    PeerClockAheadWarning,
}

/// Structured failures for invalid inputs (fail-closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerHlcError {
    InvalidTimestamp,
    InvalidLocalState,
    TimestampOverflow,
}

impl fmt::Display for PeerHlcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::InvalidTimestamp => "Waktu yang diterima tidak valid dan tidak dapat diproses.",
            Self::InvalidLocalState => "Catatan jam lokal perlu diperiksa sebelum sinkronisasi.",
            Self::TimestampOverflow => "Nilai waktu terlalu besar untuk dihitung dengan aman.",
        };
        f.write_str(text)
    }
}

impl std::error::Error for PeerHlcError {}

/// Decides how a verified peer event time affects the local clock (`RFC section 3`, step 2).
///
/// `trusted_ref = max(trusted_anchor_if_active, physical_now)`. A peer time at or below
/// `trusted_ref + LAN_PEER_DRIFT_BOUND_MICROS` is plausible; anything above is held with a warning.
pub fn evaluate_peer_occurred_at(
    peer_occurred_at_us: i64,
    last_local_occurred_at_us: Option<i64>,
    physical_now_us: i64,
    trusted_anchor_us: Option<i64>,
) -> Result<PeerHlcDecision, PeerHlcError> {
    if peer_occurred_at_us < 0 || physical_now_us < 0 || trusted_anchor_us.is_some_and(|a| a < 0) {
        return Err(PeerHlcError::InvalidTimestamp);
    }
    if last_local_occurred_at_us.is_some_and(|last| last < 0) {
        return Err(PeerHlcError::InvalidLocalState);
    }
    let trusted_ref_us = trusted_anchor_us.map_or(physical_now_us, |a| a.max(physical_now_us));
    let limit_us = trusted_ref_us
        .checked_add(LAN_PEER_DRIFT_BOUND_MICROS)
        .ok_or(PeerHlcError::TimestampOverflow)?;
    if peer_occurred_at_us > limit_us {
        return Ok(PeerHlcDecision::PeerClockAheadWarning);
    }
    match last_local_occurred_at_us {
        Some(last) if peer_occurred_at_us <= last => Ok(PeerHlcDecision::KeepLocal),
        _ => Ok(PeerHlcDecision::Advance(peer_occurred_at_us)),
    }
}
