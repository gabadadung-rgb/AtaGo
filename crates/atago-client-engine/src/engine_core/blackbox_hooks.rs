//! Thin engine-side hooks of the K3-gamma blackbox (ADR-0165). Each hook only decides what to
//! record; the ring, key, throttle and writer live in `blackbox_runtime`.

use std::collections::BTreeSet;

use atago_core::ids::EventId;
use atago_vault_sql::recovery::ReconcileReport;
use atago_vault_store::io::StoreIo;

use super::*;
use crate::blackbox::BlackboxCode;
use crate::blackbox_policy::{
    error_class, is_critical_error, is_critical_lock, lock_reason_arg, new_quarantine_count,
    ERROR_CLASS_OTHER,
};
use crate::blackbox_runtime::BlackboxStats;

/// Largest value stored as a record counter.
const BLACKBOX_MAX_COUNT_ARG: usize = u32::MAX as usize;

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    /// Replaces the disk used by the background writer (tests / platform HAL). Must be called
    /// before the first flush; it is ignored afterwards.
    pub fn set_blackbox_io(&mut self, io: Box<dyn StoreIo + Send>) {
        self.blackbox.set_io(io);
    }

    /// Counters of the blackbox (no ring bytes).
    pub fn blackbox_stats(&self) -> BlackboxStats {
        self.blackbox.stats()
    }

    pub(super) fn blackbox_record(&mut self, code: BlackboxCode, arg: u32) {
        let now = self.time_source.now_monotonic_micros();
        self.blackbox.record(now, code, arg);
    }

    /// Records the event and asks for a flush; the runtime applies the throttle.
    fn blackbox_record_and_flush(&mut self, code: BlackboxCode, arg: u32) {
        self.blackbox_record(code, arg);
        self.blackbox.request_flush();
        self.blackbox_tick();
    }

    /// Worker tick: retries a flush that was throttled, coalesced or failed.
    pub(super) fn blackbox_tick(&mut self) {
        let now = self.time_source.now_monotonic_micros();
        self.blackbox
            .service(now, &self.secret_port, &mut self.entropy);
    }

    pub(super) fn blackbox_note_command_error(&mut self, err: &ClientEngineError) {
        if is_critical_error(err) {
            self.blackbox_record_and_flush(BlackboxCode::CriticalError, error_class(err));
        } else {
            self.blackbox_record(BlackboxCode::CommandFailed, error_class(err));
        }
    }

    pub(super) fn blackbox_note_sync_error(&mut self, err: &ClientEngineError) {
        if is_critical_error(err) {
            self.blackbox_record_and_flush(BlackboxCode::CriticalError, error_class(err));
        } else {
            self.blackbox_record(BlackboxCode::SyncFailed, ERROR_CLASS_OTHER);
        }
    }

    /// Runs after the RAM session was wiped, so a flush never needs the DEK.
    pub(super) fn blackbox_note_lock(&mut self, reason: SessionLockReason) {
        let arg = lock_reason_arg(reason);
        if is_critical_lock(reason) {
            self.blackbox_record_and_flush(BlackboxCode::SessionLocked, arg);
        } else {
            self.blackbox_record(BlackboxCode::SessionLocked, arg);
        }
    }

    pub(super) fn blackbox_note_reconcile(&mut self, report: &ReconcileReport) {
        if report.rejected_count > 0 {
            let arg = u32::try_from(report.rejected_count.min(BLACKBOX_MAX_COUNT_ARG))
                .unwrap_or(u32::MAX);
            self.blackbox_record(BlackboxCode::SyncCompleted, arg);
        }
    }

    /// A quarantine is observed when the loaded set holds ids the engine did not know yet.
    pub(super) fn blackbox_note_quarantine(&mut self, incoming: &BTreeSet<EventId>) {
        let fresh = new_quarantine_count(&self.quarantined_ids, incoming);
        if fresh > 0 {
            self.blackbox_record_and_flush(BlackboxCode::QuarantineObserved, fresh);
        }
    }
}
