//! Pending causal alarm evaluation, state machine, and read-only metrics (Step 6H-5b, ADR-0108).

use std::collections::BTreeMap;

use crate::error::WorkerError;
use crate::pg_error::map_pg_error;
use crate::session::VerifiedTx;
use crate::tenant_loop::RoundReport;
use crate::worker_config::PendingAlarmThresholds;

const MICROS_PER_SEC: u64 = 1_000_000;
const TRIGGER_COUNT: &str = "count";
const TRIGGER_AGE: &str = "age";
const TRIGGER_COUNT_AND_AGE: &str = "count_and_age";

/// Aggregate metrics of `atago.pending_causal_events` for one tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingStats {
    pub count: u64,
    pub oldest_age_micros: Option<u64>,
}

impl PendingStats {
    /// Whole elapsed seconds of the oldest pending row, or `0` when the queue is empty.
    pub const fn oldest_age_secs(&self) -> u64 {
        match self.oldest_age_micros {
            Some(age) => age / MICROS_PER_SEC,
            None => 0,
        }
    }
}

/// Which threshold(s) triggered an active `PENDING_CAUSAL` alarm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlarmTrigger {
    Count,
    Age,
    CountAndAge,
}

impl AlarmTrigger {
    /// Stable lowercase trigger identifier for stderr log lines.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Count => TRIGGER_COUNT,
            Self::Age => TRIGGER_AGE,
            Self::CountAndAge => TRIGGER_COUNT_AND_AGE,
        }
    }
}

/// Per-tenant alarm state tracked across worker rounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlarmState {
    Normal,
    Alarm(AlarmTrigger),
}

/// Recorded state change for one tenant that must be emitted to stderr.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlarmTransition {
    pub tenant_id: [u8; 16],
    pub previous: AlarmState,
    pub current: AlarmState,
    pub count: u64,
    pub oldest_age_secs: u64,
}

/// Computes `PendingStats` from raw SQL values using saturating integer arithmetic.
pub const fn stats_from_raw(
    count: u64,
    oldest_parked_micros: Option<i64>,
    now_micros: i64,
) -> PendingStats {
    if count == 0 {
        return PendingStats {
            count: 0,
            oldest_age_micros: None,
        };
    }
    let age_micros = match oldest_parked_micros {
        Some(parked) => saturating_elapsed_micros(now_micros, parked),
        None => 0,
    };
    PendingStats {
        count,
        oldest_age_micros: Some(age_micros),
    }
}

const fn saturating_elapsed_micros(now_micros: i64, parked_micros: i64) -> u64 {
    let diff = (now_micros as i128).saturating_sub(parked_micros as i128);
    if diff <= 0 {
        0
    } else if diff > u64::MAX as i128 {
        u64::MAX
    } else {
        diff as u64
    }
}

/// Evaluates whether `stats` meets or exceeds the configured alarm thresholds (inclusive).
pub const fn evaluate_alarm_state(
    stats: &PendingStats,
    thresholds: &PendingAlarmThresholds,
) -> AlarmState {
    let count_exceeded = stats.count >= thresholds.max_count;
    let age_exceeded = stats.oldest_age_secs() >= thresholds.max_age_secs;
    match (count_exceeded, age_exceeded) {
        (true, true) => AlarmState::Alarm(AlarmTrigger::CountAndAge),
        (true, false) => AlarmState::Alarm(AlarmTrigger::Count),
        (false, true) => AlarmState::Alarm(AlarmTrigger::Age),
        (false, false) => AlarmState::Normal,
    }
}

/// Reads the count and oldest `parked_at` timestamp (in Unix microseconds) of pending rows
/// for the verified tenant. Read-only; protected by explicit tenant filter and RLS.
pub fn read_pending_stats(
    tx: &mut VerifiedTx<'_>,
    now_micros: i64,
) -> Result<PendingStats, WorkerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let row = tx
        .transaction()
        .query_one(
            "SELECT COUNT(*)::bigint,                     TRUNC(EXTRACT(EPOCH FROM MIN(parked_at)) * 1000000)::bigint              FROM atago.pending_causal_events              WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tenant_bytes],
        )
        .map_err(|error| map_pg_error(&error))?;
    let raw_count: i64 = row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let count = u64::try_from(raw_count).map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let oldest_parked: Option<i64> = row
        .try_get(1)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    Ok(stats_from_raw(count, oldest_parked, now_micros))
}

/// Tracks per-tenant alarm states across worker rounds and emits only state transitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAlarmTracker {
    thresholds: PendingAlarmThresholds,
    states: BTreeMap<[u8; 16], AlarmState>,
}

impl PendingAlarmTracker {
    /// Creates a new tracker where every tenant starts in `AlarmState::Normal`.
    pub fn new(thresholds: PendingAlarmThresholds) -> Self {
        Self {
            thresholds,
            states: BTreeMap::new(),
        }
    }

    /// Evaluates one tenant's metrics and returns a transition only if its alarm state changed.
    pub fn observe_tenant(
        &mut self,
        tenant_id: [u8; 16],
        stats: &PendingStats,
    ) -> Option<AlarmTransition> {
        let previous = self
            .states
            .get(&tenant_id)
            .copied()
            .unwrap_or(AlarmState::Normal);
        let current = evaluate_alarm_state(stats, &self.thresholds);
        if current == previous {
            return None;
        }
        self.states.insert(tenant_id, current);
        Some(AlarmTransition {
            tenant_id,
            previous,
            current,
            count: stats.count,
            oldest_age_secs: stats.oldest_age_secs(),
        })
    }

    /// Evaluates all processed tenants in `round`. Tenants with stats read errors or evicted
    /// sessions keep their last known state without emitting a false recovery.
    pub fn observe_round(&mut self, round: &RoundReport) -> Vec<AlarmTransition> {
        let mut transitions = Vec::new();
        for outcome in &round.processed {
            if let Ok(stats) = &outcome.report.pending_stats {
                if let Some(transition) = self.observe_tenant(outcome.tenant_id, stats) {
                    transitions.push(transition);
                }
            }
        }
        transitions
    }
}
