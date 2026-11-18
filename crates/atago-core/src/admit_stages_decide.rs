//! admit() decide stage: checks #14 and #13, then ADMIT_LEDGER (SAD section 5; ADR-0027, ADR-0031).
//!
//! Takes the `Authorized` proof by value, so running it before the authorize stage does not
//! compile. It assembles existing checks only: no new rule and no new reject code. Check #14
//! runs before #13 (ADR-0027): a REVOKED or STALE device is quarantined without reading the
//! reversal parent.
//!
//! Contract for the caller (worker, Step 6), `TODO(spec)` in the SAD: `ParentLookup::Found`
//! means the parent is already APPLIED in the ledger, not merely present (ADR-0031). This
//! function cannot enforce that; it trusts the evidence.

use crate::admit_stages_authorize::Authorized;
use crate::decision::Decision;
use crate::device_status_check::{check_device_status, DeviceStanding};
use crate::ids::EventId;
use crate::reversal_check::{
    check_reversal_not_self, check_reversal_parent, extract_reversal_parent, CausalCheck,
    ParentLookup,
};

/// The caller's answer about one parent id. It carries the id it was looked up for, so an
/// answer about another event cannot be applied to this one (ADR-0031).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParentEvidence {
    pub parent: EventId,
    pub lookup: ParentLookup,
}

/// What the decide stage needs besides the event. `None` means "no evidence given".
#[derive(Debug, Clone, Copy)]
pub struct DecideInput<'a> {
    pub parent_evidence: Option<&'a ParentEvidence>,
}

/// Evidence for another parent, or no evidence, counts as `NotFound`. That maps to
/// PENDING_CAUSAL, which can be retried; REJECT would be permanent (ADR-0031).
fn lookup_for(parent: &EventId, evidence: Option<&ParentEvidence>) -> ParentLookup {
    match evidence {
        Some(given) if given.parent == *parent => given.lookup,
        _ => ParentLookup::NotFound,
    }
}

/// Check #13 and the final result for a device that is not quarantined.
fn decide_causal(proof: &Authorized<'_, '_>, input: &DecideInput<'_>) -> Decision {
    let parent = match extract_reversal_parent(proof.shaped().root()) {
        Ok(found) => found,
        Err(code) => return Decision::Reject(code),
    };
    if let Err(code) = check_reversal_not_self(parent, proof.shaped().event_id()) {
        return Decision::Reject(code);
    }
    let lookup = parent.as_ref().map_or(ParentLookup::NotFound, |id| {
        lookup_for(id, input.parent_evidence)
    });
    match check_reversal_parent(parent, lookup) {
        CausalCheck::NotReversal | CausalCheck::ParentPresent => Decision::AdmitLedger,
        CausalCheck::ParentMissing => Decision::PendingCausal,
    }
}

/// Checks #14, then #13, then #15 (ADMIT_LEDGER). Runs after `check_authorize_stage`.
pub fn check_decide_stage(proof: Authorized<'_, '_>, input: &DecideInput<'_>) -> Decision {
    match check_device_status(proof.device_record()) {
        DeviceStanding::Quarantine => Decision::Quarantine,
        DeviceStanding::Clear => decide_causal(&proof, input),
    }
}
