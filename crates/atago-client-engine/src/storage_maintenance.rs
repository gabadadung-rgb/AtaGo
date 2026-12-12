//! Throttle decision for SQLCipher storage maintenance (SAD §6.1 item 4, ADR-0165 K3-beta).

use crate::constants::STORAGE_MAINTENANCE_MIN_INTERVAL_MICROS;

/// Whether a maintenance step may run now. A monotonic clock that appears to run backwards
/// counts as due, so a stale `last_run_micros` can never starve maintenance.
pub(crate) fn maintenance_due(last_run_micros: Option<u64>, now_micros: u64) -> bool {
    match last_run_micros {
        None => true,
        Some(last) => match now_micros.checked_sub(last) {
            Some(elapsed) => elapsed >= STORAGE_MAINTENANCE_MIN_INTERVAL_MICROS,
            None => true,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 5_000_000_000;

    #[test]
    fn first_run_is_always_due() {
        assert!(maintenance_due(None, NOW));
    }

    #[test]
    fn run_inside_the_interval_is_not_due() {
        let last = NOW - (STORAGE_MAINTENANCE_MIN_INTERVAL_MICROS - 1);
        assert!(!maintenance_due(Some(last), NOW));
    }

    #[test]
    fn run_exactly_at_the_interval_is_due() {
        let last = NOW - STORAGE_MAINTENANCE_MIN_INTERVAL_MICROS;
        assert!(maintenance_due(Some(last), NOW));
    }

    #[test]
    fn backwards_clock_is_due() {
        assert!(maintenance_due(Some(NOW + 1), NOW));
    }
}
