//! Journal policy of a planned event (SAD 3.1, ADR-0114, ADR-0119, ADR-0120). Pure: no SQL.
//!
//! The policy comes from the type registry, never from "the rows are empty": an event that
//! should carry a journal but lost it upstream must still be refused (ADR-0120 item 2.1).

use atago_core::decision::Decision;
use atago_core::type_registry::JournalPolicy;

use crate::apply::QuarantineReason;
use crate::apply_plan::{plan_as_quarantine, ApplyPlan};
use crate::error::WorkerError;

/// `p_journal_policy` text for `JournalPolicy::Required` (migration 0019).
pub const JOURNAL_POLICY_REQUIRED: &str = "REQUIRED";
/// `p_journal_policy` text for `JournalPolicy::Forbidden` (migration 0019).
pub const JOURNAL_POLICY_FORBIDDEN: &str = "FORBIDDEN";

/// Text sent to `atago.apply_admitted()` as `p_journal_policy`.
pub const fn journal_policy_label(policy: JournalPolicy) -> &'static str {
    match policy {
        JournalPolicy::Required => JOURNAL_POLICY_REQUIRED,
        JournalPolicy::Forbidden => JOURNAL_POLICY_FORBIDDEN,
    }
}

/// Checks the journal rows of an `ADMIT_LEDGER` plan against its policy, before any seal is
/// requested. `Required` without rows is permanent quarantine `NO_JOURNAL_ROWS` (ADR-0114).
/// `Forbidden` with rows is permanent quarantine `UNEXPECTED_JOURNAL_ROWS` (ADR-0120).
/// Other decisions, and the two consistent combinations, pass through unchanged.
pub fn normalize_journal_plan(plan: &ApplyPlan) -> Result<ApplyPlan, WorkerError> {
    if plan.decision != Decision::AdmitLedger {
        return Ok(plan.clone());
    }
    match (plan.journal_policy, plan.rows.is_empty()) {
        (JournalPolicy::Required, true) => {
            plan_as_quarantine(plan, QuarantineReason::NoJournalRows)
        }
        (JournalPolicy::Forbidden, false) => {
            plan_as_quarantine(plan, QuarantineReason::UnexpectedJournalRows)
        }
        (JournalPolicy::Required, false) | (JournalPolicy::Forbidden, true) => Ok(plan.clone()),
    }
}
