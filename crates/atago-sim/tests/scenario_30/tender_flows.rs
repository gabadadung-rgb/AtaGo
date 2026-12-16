//! Scenario 30 client-side tender orchestrator aggregating observed metrics.

use atago_sim::error::SimError;

use crate::harness::S30Harness;
use crate::mock_ecr::MockEcrStats;
use crate::tender_ecr::run_mode2_ecr_anti_double_charge;
use crate::tender_session::run_session_takeover_compensation_and_pin_wipe;
use crate::tender_split::run_split_standalone_edc_and_rounding;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenderFlowMetrics {
    pub edc_debit_settled_target_minor: u64,
    pub edc_credit_settled_target_minor: u64,
    pub client_events_admitted: u64,
    pub ecr_stats: MockEcrStats,
}

pub fn run_tender_flows(h: &mut S30Harness) -> Result<TenderFlowMetrics, SimError> {
    let split = run_split_standalone_edc_and_rounding(h)?;
    let ecr = run_mode2_ecr_anti_double_charge(h)?;
    let session_admitted = run_session_takeover_compensation_and_pin_wipe(h)?;
    Ok(TenderFlowMetrics {
        edc_debit_settled_target_minor: split.edc_debit_minor.saturating_add(ecr.edc_debit_minor),
        edc_credit_settled_target_minor: split
            .edc_credit_minor
            .saturating_add(ecr.edc_credit_minor),
        client_events_admitted: split
            .admitted_events
            .saturating_add(ecr.admitted_events)
            .saturating_add(session_admitted),
        ecr_stats: ecr.ecr_stats,
    })
}
