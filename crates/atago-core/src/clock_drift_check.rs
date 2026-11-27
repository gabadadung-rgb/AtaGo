//! admit() check #9, asymmetric clock drift, rollback detection, and offline window policy
//! (SAD section 5 row 9, section 9; ADR-0008, ADR-0018, ADR-0039, ADR-0111).
//!
//! Pure comparison: no hidden clock.

use crate::constants::{
    DEFAULT_OFFLINE_NORMAL_AGE_MICROS, DEFAULT_ROLLBACK_TOLERANCE_MICROS, MAX_CLOCK_DRIFT_MICROS,
    MAX_OFFLINE_NORMAL_AGE_MICROS, MAX_ROLLBACK_TOLERANCE_MICROS, MIN_OFFLINE_NORMAL_AGE_MICROS,
};
use crate::decision::{QuarantineReason, RejectCode};
use crate::error::DomainError;
use crate::type_registry::TimePolicy;

/// Validated tenant offline window and rollback policy (ADR-0111 A1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfflinePolicy {
    max_normal_age_micros: i64,
    rollback_tolerance_micros: i64,
}

impl OfflinePolicy {
    pub fn new(
        max_normal_age_micros: i64,
        rollback_tolerance_micros: i64,
    ) -> Result<Self, DomainError> {
        let valid_age = (MIN_OFFLINE_NORMAL_AGE_MICROS..=MAX_OFFLINE_NORMAL_AGE_MICROS)
            .contains(&max_normal_age_micros);
        let valid_rollback =
            (0..=MAX_ROLLBACK_TOLERANCE_MICROS).contains(&rollback_tolerance_micros);
        if !valid_age || !valid_rollback {
            return Err(DomainError::InvalidOfflinePolicy);
        }
        Ok(Self {
            max_normal_age_micros,
            rollback_tolerance_micros,
        })
    }

    pub const fn max_normal_age_micros(self) -> i64 {
        self.max_normal_age_micros
    }

    pub const fn rollback_tolerance_micros(self) -> i64 {
        self.rollback_tolerance_micros
    }
}

impl Default for OfflinePolicy {
    fn default() -> Self {
        Self {
            max_normal_age_micros: DEFAULT_OFFLINE_NORMAL_AGE_MICROS,
            rollback_tolerance_micros: DEFAULT_ROLLBACK_TOLERANCE_MICROS,
        }
    }
}

/// Distinguishes initial inbox admission from `PENDING_CAUSAL` reprocessing (ADR-0111 A2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionMode {
    Initial {
        prev_device_occurred_at: Option<i64>,
    },
    PendingReprocess {
        parked_at_micros: i64,
    },
}

/// admit() check #9 hard reject: negative timestamp or future > 15m (ADR-0111 A1.3).
pub fn check_clock_drift(occurred_at: i64, clock_now: i64) -> Result<(), RejectCode> {
    let future_excess =
        occurred_at > clock_now && occurred_at.abs_diff(clock_now) > MAX_CLOCK_DRIFT_MICROS;
    if occurred_at < 0 || future_excess {
        Err(RejectCode::ClockDrift)
    } else {
        Ok(())
    }
}

fn is_rollback_suspected(occurred_at: i64, mode: AdmissionMode, tolerance_micros: i64) -> bool {
    match mode {
        AdmissionMode::Initial {
            prev_device_occurred_at: Some(prev),
        } => occurred_at < prev && prev.abs_diff(occurred_at) > tolerance_micros.unsigned_abs(),
        AdmissionMode::Initial {
            prev_device_occurred_at: None,
        }
        | AdmissionMode::PendingReprocess { .. } => false,
    }
}

fn is_offline_window_exceeded(
    occurred_at: i64,
    clock_now: i64,
    time_policy: TimePolicy,
    offline_policy: OfflinePolicy,
    mode: AdmissionMode,
) -> bool {
    let ref_now = match mode {
        AdmissionMode::Initial { .. } => clock_now,
        AdmissionMode::PendingReprocess { parked_at_micros } => parked_at_micros,
    };
    let limit = match time_policy {
        TimePolicy::StrictLww => MIN_OFFLINE_NORMAL_AGE_MICROS,
        TimePolicy::OfflinePos => offline_policy.max_normal_age_micros(),
    };
    occurred_at < ref_now && ref_now.abs_diff(occurred_at) > limit.unsigned_abs()
}

/// Evaluates #9 hard bounds first, then #14b rollback and #14c offline age candidates (ADR-0111).
pub fn check_time_policy(
    occurred_at: i64,
    clock_now: i64,
    time_policy: TimePolicy,
    offline_policy: OfflinePolicy,
    mode: AdmissionMode,
) -> Result<Option<QuarantineReason>, RejectCode> {
    check_clock_drift(occurred_at, clock_now)?;
    if is_rollback_suspected(
        occurred_at,
        mode,
        offline_policy.rollback_tolerance_micros(),
    ) {
        return Ok(Some(QuarantineReason::ClockRollbackSuspected));
    }
    if is_offline_window_exceeded(occurred_at, clock_now, time_policy, offline_policy, mode) {
        return Ok(Some(QuarantineReason::OfflineWindowExceeded));
    }
    Ok(None)
}

/// Validated inclusive validity window (`not_before..=not_after`) for client clock checks (ADR-0111 A5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertValidityWindow {
    not_before_micros: i64,
    not_after_micros: i64,
}

impl CertValidityWindow {
    pub fn new(not_before_micros: i64, not_after_micros: i64) -> Result<Self, DomainError> {
        if not_before_micros < 0 || not_after_micros < 0 || not_before_micros > not_after_micros {
            return Err(DomainError::InvalidTimestamp);
        }
        Ok(Self {
            not_before_micros,
            not_after_micros,
        })
    }

    pub const fn not_before_micros(self) -> i64 {
        self.not_before_micros
    }

    pub const fn not_after_micros(self) -> i64 {
        self.not_after_micros
    }

    pub const fn contains(self, occurred_at_micros: i64) -> bool {
        occurred_at_micros >= self.not_before_micros && occurred_at_micros <= self.not_after_micros
    }
}

/// Guards local event timestamps before signing (ADR-0111 A5).
///
/// Rejects negative timestamps, applies monotonic HLC (`last_local + 1`) when the local clock
/// rolls back at most `MAX_CLOCK_DRIFT_MICROS` (15 minutes), refuses rollbacks beyond 15 minutes,
/// and validates the resulting timestamp against `cert_window`.
pub fn resolve_local_occurred_at(
    physical_micros: i64,
    last_local_micros: Option<i64>,
    cert_window: CertValidityWindow,
) -> Result<i64, DomainError> {
    if physical_micros < 0 {
        return Err(DomainError::InvalidTimestamp);
    }
    let effective = match last_local_micros {
        Some(last) if last < 0 => return Err(DomainError::DatabaseCorrupt),
        Some(last) if physical_micros <= last => {
            if last.abs_diff(physical_micros) > MAX_CLOCK_DRIFT_MICROS {
                return Err(DomainError::LocalClockSkewTooLarge);
            }
            last.checked_add(1).ok_or(DomainError::InvalidTimestamp)?
        }
        Some(_) | None => physical_micros,
    };
    if !cert_window.contains(effective) {
        return Err(DomainError::OutsideCertificateWindow);
    }
    Ok(effective)
}
