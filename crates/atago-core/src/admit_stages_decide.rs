//! admit() decide stage: checks #14a, #14b, #14c, then #13, then ADMIT_LEDGER
//! (SAD section 5; ADR-0027, ADR-0031, ADR-0111).

use crate::admit_stages_authorize::Authorized;
use crate::decision::{AdmitOutcome, Decision, QuarantineReason};
use crate::device_status_check::{check_device_status, DeviceStanding};
use crate::ids::EventId;
use crate::reversal_check::{
    check_reversal_not_self, check_reversal_parent, extract_reversal_parent, CausalCheck,
    ParentLookup,
};

/// The caller's answer about one parent id (ADR-0031).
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

fn lookup_for(parent: &EventId, evidence: Option<&ParentEvidence>) -> ParentLookup {
    match evidence {
        Some(given) if given.parent == *parent => given.lookup,
        _ => ParentLookup::NotFound,
    }
}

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

/// Checks #14a (device status), #14b/#14c (rollback/age), #13 (reversal), then #15 (ADMIT_LEDGER).
pub fn check_decide_stage_with_outcome(
    proof: Authorized<'_, '_>,
    input: &DecideInput<'_>,
) -> AdmitOutcome {
    if check_device_status(proof.device_record()) == DeviceStanding::Quarantine {
        return AdmitOutcome {
            decision: Decision::Quarantine,
            quarantine_reason: Some(QuarantineReason::RevokedOrStaleDevice),
        };
    }
    if let Some(reason) = proof.time_quarantine() {
        return AdmitOutcome {
            decision: Decision::Quarantine,
            quarantine_reason: Some(reason),
        };
    }
    AdmitOutcome {
        decision: decide_causal(&proof, input),
        quarantine_reason: None,
    }
}

/// Compatibility wrapper returning only `Decision`.
pub fn check_decide_stage(proof: Authorized<'_, '_>, input: &DecideInput<'_>) -> Decision {
    check_decide_stage_with_outcome(proof, input).decision
}
