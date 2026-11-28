//! Named worker constants. No magic numbers in logic (CLAUDE.md section 2).

/// Most inbox rows one claim takes (SAD 7.2).
pub const CLAIM_BATCH_LIMIT: usize = 32;
/// A claim older than this is free to take again, in seconds (SAD 7.2: 2 minutes).
pub const CLAIM_STALE_SECS: i64 = 120;

/// Number of microseconds in one second.
pub const MICROS_PER_SEC: i64 = 1_000_000;

/// Calculate the stale claim cutoff in microseconds.
/// Returns None if arithmetic overflows.
pub fn stale_before_micros(now_micros: i64) -> Option<i64> {
    now_micros.checked_sub(CLAIM_STALE_SECS.checked_mul(MICROS_PER_SEC)?)
}
/// Most chain retries after a `unique_violation` on `(tenant_id, prev_event_hash)` (SAD 7.3
/// item 4, CLAUDE.md 5.4).
/// TODO(spec): the SAD does not say whether "8 times" counts the first attempt. This code reads
/// it as 8 retries after the first attempt.
pub const MAX_CHAIN_RETRIES: u8 = 8;
/// Wait between polls when the inbox is empty, in milliseconds.
/// TODO(spec): the SAD gives no number. A starting value, to be tuned with real load.
pub const POLL_INTERVAL_MS: u64 = 1_000;

/// Most nested pending-causal reprocessings triggered by one `Applied` event (ADR-0078).
/// A real chain is 2-3 levels; 8 is a safety bound against a pathological loop.
pub const MAX_REPROCESS_DEPTH: u8 = 8;

/// True while a reprocess chain may go one level deeper. Levels 0 to `MAX_REPROCESS_DEPTH - 1`
/// are allowed, so a chain has at most `MAX_REPROCESS_DEPTH` levels (ADR-0078).
pub const fn depth_allowed(depth: u8) -> bool {
    depth < MAX_REPROCESS_DEPTH
}

/// Orphan-pending sweep: at most this many pendings are examined per pass (ADR-0087).
pub const SWEEP_LIMIT: usize = CLAIM_BATCH_LIMIT;

/// A pending whose last reprocess attempt is younger than this is skipped (ADR-0087).
/// Two minutes in microseconds, the same span as the stale-claim bound of SAD 7.2.
pub const SWEEP_RETRY_AFTER_MICROS: i64 = 2 * 60 * 1_000_000;

/// Most quarantined events released in a single worker round after inbox drain (ADR-0111 A4.6).
pub const MAX_QUARANTINE_RELEASES_PER_ROUND: usize = 16;

/// Maximum grace period in days for a `STALE` device after `lease_expires_at` before
/// permanent promotion to `REVOKED` (ADR-0118 item 1.2, Opsi A).
pub const STALE_GRACE_DAYS: i64 = 90;

/// Operational default cap for active `PENDING_CAUSAL` rows per tenant (ADR-0118 item 1.2).
pub const DEFAULT_MAX_PENDING_PER_TENANT: u64 = 1_000;

/// Operational default age threshold in seconds for stuck inbox rows (ADR-0118 item 1.2).
pub const DEFAULT_STUCK_ALARM_MAX_AGE_SECS: u64 = 300;
