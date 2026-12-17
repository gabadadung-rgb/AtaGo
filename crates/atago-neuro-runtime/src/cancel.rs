//! Cooperative atomic cancellation token (`< 50 ms` target) without async runtime dependencies.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Lightweight cloneable cancellation flag shared between cashier UI/session locks and `:neuro`.
#[derive(Debug, Clone)]
pub struct RuntimeCancelToken {
    flag: Arc<AtomicBool>,
}

impl Default for RuntimeCancelToken {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeCancelToken {
    /// Creates an active, uncancelled token.
    pub fn new() -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Signals cancellation immediately across all clones.
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }

    /// Returns `true` once cancellation has been signaled.
    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
}
