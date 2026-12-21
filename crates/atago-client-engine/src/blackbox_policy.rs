//! K3-gamma blackbox policy (ADR-0165): pure rules deciding what is recorded and when a flush to
//! disk is due. No I/O, no clock, no state: every input is an argument.

use std::collections::BTreeSet;

use atago_core::error::DomainError;
use atago_core::ids::EventId;

use crate::error::ClientEngineError;
use crate::types::SessionLockReason;

/// Minimum spacing between two flushes (not from the SAD; protects the disk from error storms).
pub const BLACKBOX_FLUSH_MIN_INTERVAL_MICROS: u64 = 10_000_000;
/// Upper bound of the counter stored for a quarantine observation.
pub const BLACKBOX_MAX_QUARANTINE_ARG: u32 = 65_535;

pub const ERROR_CLASS_OTHER: u32 = 0;
pub const ERROR_CLASS_DATABASE_FAILED: u32 = 10;
pub const ERROR_CLASS_DATABASE_CORRUPT: u32 = 100;
pub const ERROR_CLASS_VAULT_SEAL_FAILED: u32 = 101;
pub const ERROR_CLASS_SPKI_PIN_MISMATCH: u32 = 102;
pub const ERROR_CLASS_TLS_VERSION_REJECTED: u32 = 103;

pub const LOCK_REASON_ARG_IDLE_TIMEOUT: u32 = 1;
pub const LOCK_REASON_ARG_CLOCK_ROLLBACK: u32 = 2;
pub const LOCK_REASON_ARG_SHIFT_CHANGE: u32 = 3;
pub const LOCK_REASON_ARG_PIN_WIPE: u32 = 4;
pub const LOCK_REASON_ARG_RECOVERY_WIPE: u32 = 5;

/// Errors that force a flush: corrupt database, failed vault seal, SPKI pin mismatch, TLS
/// version downgrade. Any other error is only recorded.
pub fn is_critical_error(err: &ClientEngineError) -> bool {
    matches!(
        err,
        ClientEngineError::Domain(DomainError::DatabaseCorrupt | DomainError::VaultSealFailed)
            | ClientEngineError::SpkiPinMismatch
            | ClientEngineError::TlsVersionRejected
    )
}

/// Lock reasons that force a flush. They happen exactly when the DEK is already gone.
pub fn is_critical_lock(reason: SessionLockReason) -> bool {
    matches!(
        reason,
        SessionLockReason::ClockRollback
            | SessionLockReason::PinWipe
            | SessionLockReason::RecoveryWipe
    )
}

/// Small closed number describing an error, never its text or identifiers.
pub fn error_class(err: &ClientEngineError) -> u32 {
    match err {
        ClientEngineError::Domain(DomainError::DatabaseCorrupt) => ERROR_CLASS_DATABASE_CORRUPT,
        ClientEngineError::Domain(DomainError::VaultSealFailed) => ERROR_CLASS_VAULT_SEAL_FAILED,
        ClientEngineError::Domain(DomainError::DatabaseFailed) => ERROR_CLASS_DATABASE_FAILED,
        ClientEngineError::SpkiPinMismatch => ERROR_CLASS_SPKI_PIN_MISMATCH,
        ClientEngineError::TlsVersionRejected => ERROR_CLASS_TLS_VERSION_REJECTED,
        _ => ERROR_CLASS_OTHER,
    }
}

pub fn lock_reason_arg(reason: SessionLockReason) -> u32 {
    match reason {
        SessionLockReason::IdleTimeout => LOCK_REASON_ARG_IDLE_TIMEOUT,
        SessionLockReason::ClockRollback => LOCK_REASON_ARG_CLOCK_ROLLBACK,
        SessionLockReason::ShiftChange => LOCK_REASON_ARG_SHIFT_CHANGE,
        SessionLockReason::PinWipe => LOCK_REASON_ARG_PIN_WIPE,
        SessionLockReason::RecoveryWipe => LOCK_REASON_ARG_RECOVERY_WIPE,
    }
}

/// A flush is due when something changed and either nothing was flushed yet or the minimum
/// interval has passed. A clock that went backwards never counts as elapsed time.
pub fn flush_due(dirty: bool, last_flush_micros: Option<u64>, now_micros: u64) -> bool {
    dirty
        && last_flush_micros.is_none_or(|last| {
            now_micros.saturating_sub(last) >= BLACKBOX_FLUSH_MIN_INTERVAL_MICROS
        })
}

/// Number of ids in `incoming` that are not in `known`, capped at `BLACKBOX_MAX_QUARANTINE_ARG`.
pub fn new_quarantine_count(known: &BTreeSet<EventId>, incoming: &BTreeSet<EventId>) -> u32 {
    let fresh = incoming.difference(known).count();
    u32::try_from(fresh)
        .unwrap_or(BLACKBOX_MAX_QUARANTINE_ARG)
        .min(BLACKBOX_MAX_QUARANTINE_ARG)
}
