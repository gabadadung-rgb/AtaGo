//! Convergence rules (`E-09`): `Erased` is absorbing; strict LWW only between upserts.

use crate::constants::HASH_LEN;

use super::reject::PiiRejectCode;
use super::types::{PiiOp, VerifiedPii};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartyState {
    Absent,
    Active {
        occurred_at_us: i64,
        envelope_hash: [u8; HASH_LEN],
    },
    Erased,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeOutcome {
    /// Replace the stored state with this one.
    Apply(PartyState),
    /// Idempotent replay: nothing changes.
    NoOp,
}

fn merge_upsert(
    current: &PartyState,
    incoming: &VerifiedPii,
) -> Result<MergeOutcome, PiiRejectCode> {
    let next = PartyState::Active {
        occurred_at_us: incoming.occurred_at_us,
        envelope_hash: incoming.envelope_hash,
    };
    match current {
        PartyState::Erased => Err(PiiRejectCode::PartyRefErased),
        PartyState::Absent => Ok(MergeOutcome::Apply(next)),
        PartyState::Active {
            occurred_at_us,
            envelope_hash,
        } => {
            let have = (*occurred_at_us, *envelope_hash);
            let want = (incoming.occurred_at_us, incoming.envelope_hash);
            match want.cmp(&have) {
                std::cmp::Ordering::Equal => Ok(MergeOutcome::NoOp),
                std::cmp::Ordering::Less => Err(PiiRejectCode::StaleVersion),
                std::cmp::Ordering::Greater => Ok(MergeOutcome::Apply(next)),
            }
        }
    }
}

/// Merges a verified envelope into the current per-party state.
pub fn merge(current: &PartyState, incoming: &VerifiedPii) -> Result<MergeOutcome, PiiRejectCode> {
    match incoming.op {
        PiiOp::Upsert => merge_upsert(current, incoming),
        PiiOp::Erase if *current == PartyState::Erased => Ok(MergeOutcome::NoOp),
        PiiOp::Erase => Ok(MergeOutcome::Apply(PartyState::Erased)),
    }
}
