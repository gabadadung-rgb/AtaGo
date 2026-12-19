//! Monotonic backoff timer evaluation and deterministic fake clock for tests.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::vault_v2::consts::{MICROS_PER_MS, SERVER_FLAG_ABSENT, SERVER_FLAG_PRESENT};
use crate::vault_v2::error::ClockError;
use crate::vault_v2::ports::MonotonicClockPort;
use crate::vault_v2::types::{BackoffTimer, TimerEval};

impl BackoffTimer {
    /// Creates an inactive (unlocked) timer with all fields zeroed.
    pub const fn inactive() -> Self {
        Self {
            backoff_ms: 0,
            lock_started_mono_ms: 0,
            last_seen_mono_ms: 0,
            server_flag: SERVER_FLAG_ABSENT,
            lock_started_server_us: 0,
        }
    }

    /// Creates a new active backoff timer starting at `now_mono_ms`.
    /// Records the anchored server timestamp when present.
    pub fn new_active(backoff_ms: u64, now_mono_ms: u64, anchored_server_us: Option<i64>) -> Self {
        if backoff_ms == 0 {
            return Self::inactive();
        }
        let (server_flag, lock_started_server_us) = match anchored_server_us {
            Some(us) => (SERVER_FLAG_PRESENT, us),
            None => (SERVER_FLAG_ABSENT, 0),
        };
        Self {
            backoff_ms,
            lock_started_mono_ms: now_mono_ms,
            last_seen_mono_ms: now_mono_ms,
            server_flag,
            lock_started_server_us,
        }
    }

    /// Returns true if this timer currently holds a non-zero backoff duration.
    pub const fn is_active(&self) -> bool {
        self.backoff_ms > 0
    }

    /// Evaluates elapsed monotonic time against `backoff_ms`.
    ///
    /// On reboot (`now_mono_ms < last_seen_mono_ms`), checks the anchored server shortcut first;
    /// overflow or missing server time fails closed by resetting the full backoff duration.
    pub fn evaluate(&mut self, now_mono_ms: u64, anchored_server_us: Option<i64>) -> TimerEval {
        if self.backoff_ms == 0 {
            return TimerEval::Unlocked;
        }
        if now_mono_ms < self.last_seen_mono_ms {
            if self.server_shortcut_allows_unlock(anchored_server_us) {
                *self = Self::inactive();
                return TimerEval::Unlocked;
            }
            self.lock_started_mono_ms = now_mono_ms;
            self.last_seen_mono_ms = now_mono_ms;
            return TimerEval::RebootReset {
                remaining_ms: self.backoff_ms,
            };
        }
        self.last_seen_mono_ms = now_mono_ms;
        let elapsed = now_mono_ms.saturating_sub(self.lock_started_mono_ms);
        if elapsed >= self.backoff_ms {
            *self = Self::inactive();
            TimerEval::Unlocked
        } else {
            TimerEval::Locked {
                remaining_ms: self.backoff_ms.saturating_sub(elapsed),
            }
        }
    }

    fn server_shortcut_allows_unlock(&self, anchored_server_us: Option<i64>) -> bool {
        if self.server_flag != SERVER_FLAG_PRESENT {
            return false;
        }
        let Some(server_now) = anchored_server_us else {
            return false;
        };
        let Ok(backoff_ms_i64) = i64::try_from(self.backoff_ms) else {
            return false;
        };
        let Some(backoff_us) = backoff_ms_i64.checked_mul(MICROS_PER_MS) else {
            return false;
        };
        let Some(unlock_at) = self.lock_started_server_us.checked_add(backoff_us) else {
            return false;
        };
        server_now >= unlock_at
    }
}

/// Deterministic monotonic clock for unit/integration tests (integer milliseconds only).
#[derive(Debug)]
pub struct FakeMonotonicClock {
    now_ms: AtomicU64,
}

impl FakeMonotonicClock {
    pub fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(initial_ms),
        }
    }

    pub fn set(&self, value_ms: u64) {
        self.now_ms.store(value_ms, Ordering::SeqCst);
    }

    pub fn advance(&self, delta_ms: u64) {
        let current = self.now_ms.load(Ordering::SeqCst);
        self.now_ms
            .store(current.saturating_add(delta_ms), Ordering::SeqCst);
    }

    pub fn rewind(&self, value_ms: u64) {
        self.now_ms.store(value_ms, Ordering::SeqCst);
    }
}

impl MonotonicClockPort for FakeMonotonicClock {
    fn now_mono_ms(&self) -> Result<u64, ClockError> {
        Ok(self.now_ms.load(Ordering::SeqCst))
    }
}
