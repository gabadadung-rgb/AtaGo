//! Idle-lock gate for the local database (SAD 6, section 9 scenario 15, Irisan 4E-2).
//!
//! The connection is opened only through `VaultSession::with_dek`, so the DEK never leaves the
//! session. Whenever the vault is found locked the connection is dropped, which closes it and
//! lets SQLCipher forget its key. Time comes in as an argument (no hidden clock).
//!
//! Limit: idle expiry is only noticed when a method is called with a clock reading. The caller
//! must call `sync_lock(now)` periodically (same limit as `VaultGate`, TODO(spec)).
//! Raw `LocalDb` handles opened elsewhere with the DEK are not covered by this gate (ADR-0070).

use std::path::{Path, PathBuf};

use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::pin_attempt_store::PinAttemptStore;
use atago_core::vault_unlock::VaultSession;

use crate::record::{record_chained, RecordInput};
use crate::LocalDb;

/// Local database that can only be used while the vault session is open.
pub struct GuardedDb {
    path: PathBuf,
    db: Option<LocalDb>,
}

fn open_with_session<S: PinAttemptStore>(
    path: &Path,
    session: &mut VaultSession<S>,
    now: MonotonicMicros,
) -> Result<LocalDb, DomainError> {
    session.with_dek(now, |dek| LocalDb::open(path, dek))?
}

impl GuardedDb {
    /// Opens the database. Fails with `VaultLocked` when the session is not open at `now`.
    pub fn open<S: PinAttemptStore>(
        path: &Path,
        session: &mut VaultSession<S>,
        now: MonotonicMicros,
    ) -> Result<Self, DomainError> {
        let db = open_with_session(path, session, now)?;
        Ok(Self {
            path: path.to_path_buf(),
            db: Some(db),
        })
    }

    /// Opens the connection again after the PIN was entered again.
    pub fn reopen<S: PinAttemptStore>(
        &mut self,
        session: &mut VaultSession<S>,
        now: MonotonicMicros,
    ) -> Result<(), DomainError> {
        self.db = Some(open_with_session(&self.path, session, now)?);
        Ok(())
    }

    /// Records one event. The lock gate runs first; a locked vault closes the connection and
    /// writes nothing. A successful record counts as activity (`touch`).
    pub fn record<S: PinAttemptStore>(
        &mut self,
        session: &mut VaultSession<S>,
        now: MonotonicMicros,
        input: &RecordInput<'_>,
    ) -> Result<(), DomainError> {
        if let Err(error) = session.require_unlocked(now) {
            self.db = None;
            return Err(error);
        }
        let db = self.db.as_ref().ok_or(DomainError::VaultLocked)?;
        record_chained(db, input)?;
        // The event is already committed. If `touch` still fails, close the connection (fail
        // closed) instead of reporting a failure for data that is saved.
        if session.touch(now).is_err() {
            self.db = None;
        }
        Ok(())
    }

    /// Effective lock state. Closes the connection when the vault is found locked.
    pub fn sync_lock<S: PinAttemptStore>(
        &mut self,
        session: &mut VaultSession<S>,
        now: MonotonicMicros,
    ) -> LockState {
        let state = session.state(now);
        if state == LockState::Locked {
            self.db = None;
        }
        state
    }

    /// Locks the vault on a shift change and closes the connection at once.
    pub fn lock_on_shift_change<S: PinAttemptStore>(&mut self, session: &mut VaultSession<S>) {
        session.lock_on_shift_change();
        self.db = None;
    }

    /// Whether a connection is currently held.
    pub fn is_open(&self) -> bool {
        self.db.is_some()
    }
}
