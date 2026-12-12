//! K3-gamma Fase 2 (ADR-0165): pure rules of the blackbox runtime: which errors and locks are
//! critical, the flush throttle and the quarantine delta. No engine, no I/O.

use std::collections::BTreeSet;

use atago_client_engine::blackbox_policy::{
    error_class, flush_due, is_critical_error, is_critical_lock, lock_reason_arg,
    new_quarantine_count, BLACKBOX_FLUSH_MIN_INTERVAL_MICROS, BLACKBOX_MAX_QUARANTINE_ARG,
};
use atago_client_engine::{ClientEngineError, SessionLockReason};
use atago_core::error::DomainError;
use atago_core::ids::EventId;

fn event(byte: u8) -> EventId {
    EventId::from_bytes([byte; 16])
}

#[test]
fn only_the_named_errors_are_critical() -> Result<(), String> {
    let critical = [
        ClientEngineError::Domain(DomainError::DatabaseCorrupt),
        ClientEngineError::Domain(DomainError::VaultSealFailed),
        ClientEngineError::SpkiPinMismatch,
        ClientEngineError::TlsVersionRejected,
    ];
    for err in &critical {
        assert!(is_critical_error(err), "{err:?} harus kritis");
        assert_ne!(error_class(err), 0, "{err:?} harus punya kelas sendiri");
    }
    let ordinary = [
        ClientEngineError::Domain(DomainError::DatabaseFailed),
        ClientEngineError::HttpTransportFailed,
        ClientEngineError::InvalidPin { remaining: 2 },
        ClientEngineError::PinWipeRequired,
        ClientEngineError::ChainRecoveryBlocking,
        ClientEngineError::VaultLocked,
        ClientEngineError::ItemNotFound,
    ];
    for err in &ordinary {
        assert!(!is_critical_error(err), "{err:?} tidak boleh kritis");
    }
    Ok(())
}

#[test]
fn critical_error_classes_are_distinct() -> Result<(), String> {
    let classes = [
        error_class(&ClientEngineError::Domain(DomainError::DatabaseCorrupt)),
        error_class(&ClientEngineError::Domain(DomainError::VaultSealFailed)),
        error_class(&ClientEngineError::SpkiPinMismatch),
        error_class(&ClientEngineError::TlsVersionRejected),
    ];
    let unique: BTreeSet<u32> = classes.iter().copied().collect();
    assert_eq!(unique.len(), classes.len());
    Ok(())
}

#[test]
fn only_clock_rollback_and_pin_wipe_locks_are_critical() -> Result<(), String> {
    assert!(is_critical_lock(SessionLockReason::ClockRollback));
    assert!(is_critical_lock(SessionLockReason::PinWipe));
    assert!(!is_critical_lock(SessionLockReason::IdleTimeout));
    assert!(!is_critical_lock(SessionLockReason::ShiftChange));
    let args: BTreeSet<u32> = [
        SessionLockReason::IdleTimeout,
        SessionLockReason::ClockRollback,
        SessionLockReason::ShiftChange,
        SessionLockReason::PinWipe,
    ]
    .into_iter()
    .map(lock_reason_arg)
    .collect();
    assert_eq!(args.len(), 4);
    Ok(())
}

#[test]
fn flush_due_follows_dirty_flag_and_minimum_interval() -> Result<(), String> {
    let interval = BLACKBOX_FLUSH_MIN_INTERVAL_MICROS;
    assert_eq!(interval, 10_000_000);
    assert!(!flush_due(false, None, 1_000));
    assert!(flush_due(true, None, 0));
    assert!(!flush_due(true, Some(100), 100 + interval - 1));
    assert!(flush_due(true, Some(100), 100 + interval));
    // A clock that went backwards never counts as elapsed time.
    assert!(!flush_due(true, Some(5_000_000_000), 100));
    Ok(())
}

#[test]
fn quarantine_count_is_set_difference_and_bounded() -> Result<(), String> {
    let known: BTreeSet<EventId> = [event(1), event(2)].into_iter().collect();
    let same = known.clone();
    assert_eq!(new_quarantine_count(&known, &same), 0);
    let grown: BTreeSet<EventId> = [event(1), event(2), event(3)].into_iter().collect();
    assert_eq!(new_quarantine_count(&known, &grown), 1);
    let shrunk: BTreeSet<EventId> = [event(1)].into_iter().collect();
    assert_eq!(new_quarantine_count(&known, &shrunk), 0);
    let empty = BTreeSet::new();
    assert_eq!(new_quarantine_count(&empty, &grown), 3);
    let huge: BTreeSet<EventId> = (0..=u16::MAX)
        .map(|n| {
            let [hi, lo] = n.to_be_bytes();
            let mut id = [0u8; 16];
            id[14] = hi;
            id[15] = lo;
            EventId::from_bytes(id)
        })
        .collect();
    assert_eq!(
        new_quarantine_count(&empty, &huge),
        BLACKBOX_MAX_QUARANTINE_ARG
    );
    Ok(())
}
