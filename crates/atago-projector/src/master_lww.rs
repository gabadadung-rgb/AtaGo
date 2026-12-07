//! Whole-record "latest wins" comparison for master data (errata E-046, Fase 12B-1A slice D1).
//!
//! Zero I/O, zero floats. Comparison order: `occurred_at_us`, then `actor_id`, then `event_id`;
//! both ids are compared as raw 16-byte values. The older catalog/cost comparison
//! (`atago_core::catalog_lww::is_newer_lww`) is intentionally left untouched.

use std::cmp::Ordering;

use atago_core::constants::UUID_LEN;
use atago_core::ids::{ActorId, EventId};

/// Winner key of one master-data record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MasterWatermark {
    pub occurred_at_us: i64,
    pub actor_id: ActorId,
    pub event_id: EventId,
}

impl Default for MasterWatermark {
    fn default() -> Self {
        Self {
            occurred_at_us: 0,
            actor_id: ActorId::from_bytes([0u8; UUID_LEN]),
            event_id: EventId::from_bytes([0u8; UUID_LEN]),
        }
    }
}

/// Result of comparing an incoming event against the stored winner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MasterLwwOutcome {
    /// The candidate is strictly newer: replace the whole record.
    Replace,
    /// The candidate is the stored winner itself: nothing to do.
    AlreadyApplied,
    /// The candidate is older: ignore it.
    Stale,
}

fn sort_key(mark: &MasterWatermark) -> (i64, [u8; UUID_LEN], [u8; UUID_LEN]) {
    (
        mark.occurred_at_us,
        *mark.actor_id.as_bytes(),
        *mark.event_id.as_bytes(),
    )
}

/// Compares `candidate` against `current`: `occurred_at_us`, then `actor_id`, then `event_id`.
/// A negative timestamp on either side never wins (same guard as `is_newer_lww`).
pub fn compare_master_lww(
    candidate: &MasterWatermark,
    current: &MasterWatermark,
) -> MasterLwwOutcome {
    if candidate.occurred_at_us < 0 || current.occurred_at_us < 0 {
        return MasterLwwOutcome::Stale;
    }
    match sort_key(candidate).cmp(&sort_key(current)) {
        Ordering::Greater => MasterLwwOutcome::Replace,
        Ordering::Equal => MasterLwwOutcome::AlreadyApplied,
        Ordering::Less => MasterLwwOutcome::Stale,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mark(time: i64, actor: u8, event: u8) -> MasterWatermark {
        MasterWatermark {
            occurred_at_us: time,
            actor_id: ActorId::from_bytes([actor; UUID_LEN]),
            event_id: EventId::from_bytes([event; UUID_LEN]),
        }
    }

    fn outcome(candidate: MasterWatermark, current: MasterWatermark) -> MasterLwwOutcome {
        compare_master_lww(&candidate, &current)
    }

    fn winner_of(events: &[MasterWatermark]) -> MasterWatermark {
        events
            .iter()
            .fold(MasterWatermark::default(), |current, candidate| {
                if compare_master_lww(candidate, &current) == MasterLwwOutcome::Replace {
                    *candidate
                } else {
                    current
                }
            })
    }

    #[test]
    fn newer_time_replaces() {
        assert_eq!(
            outcome(mark(200, 1, 1), mark(100, 1, 1)),
            MasterLwwOutcome::Replace
        );
    }

    #[test]
    fn older_time_is_stale() {
        assert_eq!(
            outcome(mark(100, 1, 1), mark(200, 1, 1)),
            MasterLwwOutcome::Stale
        );
    }

    #[test]
    fn time_tie_larger_actor_replaces() {
        assert_eq!(
            outcome(mark(100, 2, 1), mark(100, 1, 1)),
            MasterLwwOutcome::Replace
        );
    }

    #[test]
    fn time_tie_smaller_actor_is_stale() {
        assert_eq!(
            outcome(mark(100, 1, 1), mark(100, 2, 1)),
            MasterLwwOutcome::Stale
        );
    }

    #[test]
    fn actor_tie_larger_event_replaces() {
        assert_eq!(
            outcome(mark(100, 1, 2), mark(100, 1, 1)),
            MasterLwwOutcome::Replace
        );
    }

    #[test]
    fn actor_tie_smaller_event_is_stale() {
        assert_eq!(
            outcome(mark(100, 1, 1), mark(100, 1, 2)),
            MasterLwwOutcome::Stale
        );
    }

    #[test]
    fn identical_event_is_already_applied() {
        assert_eq!(
            outcome(mark(100, 1, 1), mark(100, 1, 1)),
            MasterLwwOutcome::AlreadyApplied
        );
    }

    #[test]
    fn time_dominates_actor_and_event() {
        assert_eq!(
            outcome(mark(200, 1, 1), mark(100, 9, 9)),
            MasterLwwOutcome::Replace
        );
    }

    #[test]
    fn negative_time_never_replaces() {
        assert_eq!(
            outcome(mark(-1, 9, 9), MasterWatermark::default()),
            MasterLwwOutcome::Stale
        );
        assert_eq!(
            outcome(mark(5, 1, 1), mark(-1, 0, 0)),
            MasterLwwOutcome::Stale
        );
    }

    #[test]
    fn arrival_order_does_not_matter() {
        let (a, b, c, d) = (
            mark(100, 1, 1),
            mark(100, 2, 1),
            mark(200, 1, 1),
            mark(200, 1, 2),
        );
        assert_eq!(winner_of(&[a, b, c, d]), d);
        assert_eq!(winner_of(&[d, c, b, a]), d);
        assert_eq!(winner_of(&[c, a, d, b]), d);
        assert_eq!(winner_of(&[b, d, a, c]), d);
    }
}
