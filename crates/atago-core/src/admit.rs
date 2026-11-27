//! Public `admit()` and `admit_with_outcome()`: the single source of truth for admission
//! (SAD section 5; ADR-0026, ADR-0031, ADR-0036, ADR-0111).

use crate::admit_profile::AdmitProfile;
use crate::admit_stages::{check_device_stage, check_shape, DeviceStageInput, ShapeInput};
use crate::admit_stages_authorize::{check_authorize_stage, AuthorizeInput};
use crate::admit_stages_decide::{check_decide_stage_with_outcome, DecideInput};
use crate::decision::{AdmitOutcome, Decision, RejectCode};

/// Everything `admit()` reads. The caller looks everything up; `admit()` looks up nothing.
#[derive(Debug, Clone, Copy)]
pub struct AdmitInput<'a> {
    pub profile: AdmitProfile,
    pub shape: ShapeInput<'a>,
    pub device: DeviceStageInput<'a>,
    pub authorize: AuthorizeInput<'a>,
    pub decide: DecideInput<'a>,
}

fn run_stages(input: &AdmitInput<'_>) -> Result<AdmitOutcome, RejectCode> {
    let shaped = check_shape(&input.shape)?;
    let authenticated = check_device_stage(&shaped, &input.device, input.profile)?;
    let authorized = check_authorize_stage(authenticated, &input.authorize)?;
    Ok(check_decide_stage_with_outcome(authorized, &input.decide))
}

/// Decides one event and exposes the `QuarantineReason` when quarantined (ADR-0111 A3.3).
pub fn admit_with_outcome(input: &AdmitInput<'_>) -> AdmitOutcome {
    match run_stages(input) {
        Ok(outcome) => outcome,
        Err(code) => AdmitOutcome {
            decision: Decision::Reject(code),
            quarantine_reason: None,
        },
    }
}

/// Decides one event: `AdmitLedger`, `PendingCausal`, `Quarantine` or `Reject(code)`.
pub fn admit(input: &AdmitInput<'_>) -> Decision {
    admit_with_outcome(input).decision
}
