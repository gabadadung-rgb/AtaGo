//! Public `admit()`: the single source of truth for admission (SAD section 5; ADR-0026,
//! ADR-0031, ADR-0036).
//!
//! Pure: no SQL, no network, no hidden clock (the time is `AuthorizeInput::clock_now_micros`).
//! It only chains the four stages, which hold every check. No rule is written here and no
//! reject code is new. A stage failure stops the chain, so the first failure wins.
//!
//! Execution order (ADR-0027): #1, #2, #3, #7, #4, #5, #6, #8, #9, #10, #11, #12, #14, #13, #15.
//!
//! `AdmitProfile::Production` runs every check. `AdmitProfile::Foundation` (feature
//! `foundation-ed25519`, tests only) skips #5. Production use still waits for the open items
//! of ADR-0034 and ADR-0035 (independent audit, cargo-deny, cargo-fuzz).

use crate::admit_profile::AdmitProfile;
use crate::admit_stages::{check_device_stage, check_shape, DeviceStageInput, ShapeInput};
use crate::admit_stages_authorize::{check_authorize_stage, AuthorizeInput};
use crate::admit_stages_decide::{check_decide_stage, DecideInput};
use crate::decision::{Decision, RejectCode};

/// Everything `admit()` reads. The caller looks everything up; `admit()` looks up nothing.
#[derive(Debug, Clone, Copy)]
pub struct AdmitInput<'a> {
    pub profile: AdmitProfile,
    pub shape: ShapeInput<'a>,
    pub device: DeviceStageInput<'a>,
    pub authorize: AuthorizeInput<'a>,
    pub decide: DecideInput<'a>,
}

/// Runs the four stages in order. A reject code stops the chain.
fn run_stages(input: &AdmitInput<'_>) -> Result<Decision, RejectCode> {
    let shaped = check_shape(&input.shape)?;
    let authenticated = check_device_stage(&shaped, &input.device, input.profile)?;
    let authorized = check_authorize_stage(authenticated, &input.authorize)?;
    Ok(check_decide_stage(authorized, &input.decide))
}

/// Decides one event: `AdmitLedger`, `PendingCausal`, `Quarantine` or `Reject(code)`.
pub fn admit(input: &AdmitInput<'_>) -> Decision {
    match run_stages(input) {
        Ok(decision) => decision,
        Err(code) => Decision::Reject(code),
    }
}
