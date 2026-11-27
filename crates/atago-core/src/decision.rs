//! Closed result type of `admit()` (ADR-0005, SAD 4.4 and section 5).
//!
//! `ALREADY_APPLIED` is a worker result (SAD 7.3), not an `admit()` result,
//! so it does not appear here.

/// The ten REJECT codes, in the order of the SAD section 5 table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectCode {
    Malformed,
    UnknownType,
    BadDeviceSig,
    BadActorSig,
    UnknownDevice,
    DeviceChainGap,
    ClockDrift,
    Unbalanced,
    ForbiddenCapability,
    StepUpRequired,
}

impl RejectCode {
    /// Every code, in SAD table order.
    pub const ALL: [RejectCode; 10] = [
        RejectCode::Malformed,
        RejectCode::UnknownType,
        RejectCode::BadDeviceSig,
        RejectCode::BadActorSig,
        RejectCode::UnknownDevice,
        RejectCode::DeviceChainGap,
        RejectCode::ClockDrift,
        RejectCode::Unbalanced,
        RejectCode::ForbiddenCapability,
        RejectCode::StepUpRequired,
    ];

    /// SAD name of the code, exactly as written in the section 5 table.
    pub const fn name(self) -> &'static str {
        match self {
            RejectCode::Malformed => "MALFORMED",
            RejectCode::UnknownType => "UNKNOWN_TYPE",
            RejectCode::BadDeviceSig => "BAD_DEVICE_SIG",
            RejectCode::BadActorSig => "BAD_ACTOR_SIG",
            RejectCode::UnknownDevice => "UNKNOWN_DEVICE",
            RejectCode::DeviceChainGap => "DEVICE_CHAIN_GAP",
            RejectCode::ClockDrift => "CLOCK_DRIFT",
            RejectCode::Unbalanced => "UNBALANCED",
            RejectCode::ForbiddenCapability => "FORBIDDEN_CAPABILITY",
            RejectCode::StepUpRequired => "STEP_UP_REQUIRED",
        }
    }
}

/// Closed result of `admit()` (ADR-0005).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    AdmitLedger,
    PendingCausal,
    Quarantine,
    Reject(RejectCode),
}

impl Decision {
    /// `decision` string used in the process seal (SAD 4.4, frozen contract).
    /// REJECT is never sealed, so it has no label.
    pub const fn seal_label(self) -> Option<&'static str> {
        match self {
            Decision::AdmitLedger => Some("ADMIT_LEDGER"),
            Decision::PendingCausal => Some("PENDING_CAUSAL"),
            Decision::Quarantine => Some("QUARANTINE"),
            Decision::Reject(_) => None,
        }
    }
}

/// Specific reason why `admit()` returned `Decision::Quarantine` (ADR-0111 A3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineReason {
    RevokedOrStaleDevice,
    ClockRollbackSuspected,
    OfflineWindowExceeded,
}

/// Decision of `admit_with_outcome()` carrying the quarantine reason when applicable (ADR-0111).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmitOutcome {
    pub decision: Decision,
    pub quarantine_reason: Option<QuarantineReason>,
}
