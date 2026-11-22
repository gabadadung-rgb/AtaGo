//! Named worker constants. No magic numbers in logic (CLAUDE.md section 2).

/// Most inbox rows one claim takes (SAD 7.2).
pub const CLAIM_BATCH_LIMIT: usize = 32;
/// A claim older than this is free to take again, in seconds (SAD 7.2: 2 minutes).
pub const CLAIM_STALE_SECS: i64 = 120;
/// Most chain retries after a `unique_violation` on `(tenant_id, prev_event_hash)` (SAD 7.3
/// item 4, CLAUDE.md 5.4).
/// TODO(spec): the SAD does not say whether "8 times" counts the first attempt. This code reads
/// it as 8 retries after the first attempt.
pub const MAX_CHAIN_RETRIES: u8 = 8;
/// Wait between polls when the inbox is empty, in milliseconds.
/// TODO(spec): the SAD gives no number. A starting value, to be tuned with real load.
pub const POLL_INTERVAL_MS: u64 = 1_000;
