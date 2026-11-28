//! U3 (`sync_inbox`) stuck-row alarm evaluation, state machine, and read-only metrics
//! (ADR-0118 item 1.2, modeled after ADR-0108).

use std::collections::BTreeMap;

use crate::error::WorkerError;
use crate::pg_error::map_pg_error;
use crate::session::VerifiedTx;
use crate::tenant_loop::RoundReport;
use crate::worker_config::StuckAlarmThresholds;

const MICROS_PER_SEC: u64 = 1_000_000;

/// Aggregate metrics of unprocessed `atago.sync_inbox` rows whose age from `received_at`
/// has reached or exceeded `stuck_alarm_max_age_secs` for one tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StuckStats {
    pub count: u64,
    pub oldest_age_micros: Option<u64>,
}

impl StuckStats {
    /// Whole elapsed seconds of the oldest stuck row, or `0` when none meet the threshold.
    pub const fn oldest_age_secs(&self) -> u64 {
        match self.oldest_age_micros {
            Some(age) => age / MICROS_PER_SEC,
            None => 0,
        }
    }
}

/// Per-tenant alarm state for `U3` stuck rows tracked across worker rounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StuckAlarmState {
    Normal,
    Alarm,
}

/// Recorded state change for one tenant that must be emitted to stderr.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StuckAlarmTransition {
    pub tenant_id: [u8; 16],
    pub previous: StuckAlarmState,
    pub current: StuckAlarmState,
    pub count: u64,
    pub oldest_age_secs: u64,
}

/// Computes `StuckStats` from raw SQL values using saturating integer arithmetic.
pub const fn stuck_stats_from_raw(
    count: u64,
    oldest_received_micros: Option<i64>,
    now_micros: i64,
) -> StuckStats {
    if count == 0 {
        return StuckStats {
            count: 0,
            oldest_age_micros: None,
        };
    }
    let age_micros = match oldest_received_micros {
        Some(received) => saturating_elapsed_micros(now_micros, received),
        None => 0,
    };
    StuckStats {
        count,
        oldest_age_micros: Some(age_micros),
    }
}

const fn saturating_elapsed_micros(now_micros: i64, received_micros: i64) -> u64 {
    let diff = (now_micros as i128).saturating_sub(received_micros as i128);
    if diff <= 0 {
        0
    } else if diff > u64::MAX as i128 {
        u64::MAX
    } else {
        diff as u64
    }
}

/// Evaluates whether `stats` contains at least one stuck row meeting or exceeding
/// `thresholds.max_age_secs` (inclusive).
pub const fn evaluate_stuck_alarm_state(
    stats: &StuckStats,
    thresholds: &StuckAlarmThresholds,
) -> StuckAlarmState {
    if stats.count >= 1 && stats.oldest_age_secs() >= thresholds.max_age_secs {
        StuckAlarmState::Alarm
    } else {
        StuckAlarmState::Normal
    }
}

/// Reads the count and oldest `received_at` timestamp (in Unix microseconds) of unprocessed
/// `sync_inbox` rows whose age has reached `thresholds.max_age_secs` for the verified tenant.
/// Read-only; protected by explicit tenant filter and RLS.
pub fn read_stuck_stats(
    tx: &mut VerifiedTx<'_>,
    now_micros: i64,
    thresholds: &StuckAlarmThresholds,
) -> Result<StuckStats, WorkerError> {
    let threshold_micros =
        i64::try_from(thresholds.max_age_secs.saturating_mul(MICROS_PER_SEC)).unwrap_or(i64::MAX);
    let cutoff_micros = now_micros.saturating_sub(threshold_micros);
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let row = tx
        .transaction()
        .query_one(
            "SELECT COUNT(*)::bigint,                     TRUNC(EXTRACT(EPOCH FROM MIN(received_at)) * 1000000)::bigint              FROM atago.sync_inbox              WHERE tenant_id = encode($1::bytea, 'hex')::uuid                AND processed_at IS NULL                AND received_at <= timestamptz 'epoch' + $2::bigint * interval '1 microsecond'",
            &[&tenant_bytes, &cutoff_micros],
        )
        .map_err(|error| map_pg_error(&error))?;
    let raw_count: i64 = row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let count = u64::try_from(raw_count).map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let oldest_received: Option<i64> = row
        .try_get(1)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    Ok(stuck_stats_from_raw(count, oldest_received, now_micros))
}

/// Tracks per-tenant `U3` stuck alarm states across worker rounds and emits only transitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StuckAlarmTracker {
    thresholds: StuckAlarmThresholds,
    states: BTreeMap<[u8; 16], StuckAlarmState>,
}

impl StuckAlarmTracker {
    /// Creates a new tracker where every tenant starts in `StuckAlarmState::Normal`.
    pub fn new(thresholds: StuckAlarmThresholds) -> Self {
        Self {
            thresholds,
            states: BTreeMap::new(),
        }
    }

    /// Evaluates one tenant's stuck metrics and returns a transition only if its state changed.
    pub fn observe_tenant(
        &mut self,
        tenant_id: [u8; 16],
        stats: &StuckStats,
    ) -> Option<StuckAlarmTransition> {
        let previous = self
            .states
            .get(&tenant_id)
            .copied()
            .unwrap_or(StuckAlarmState::Normal);
        let current = evaluate_stuck_alarm_state(stats, &self.thresholds);
        if current == previous {
            return None;
        }
        self.states.insert(tenant_id, current);
        Some(StuckAlarmTransition {
            tenant_id,
            previous,
            current,
            count: stats.count,
            oldest_age_secs: stats.oldest_age_secs(),
        })
    }

    /// Evaluates all processed tenants in `round`. Tenants with stats read errors or evicted
    /// sessions keep their last known state without emitting a false recovery.
    pub fn observe_round(&mut self, round: &RoundReport) -> Vec<StuckAlarmTransition> {
        let mut transitions = Vec::new();
        for outcome in &round.processed {
            if let Ok(stats) = &outcome.report.stuck_stats {
                if let Some(transition) = self.observe_tenant(outcome.tenant_id, stats) {
                    transitions.push(transition);
                }
            }
        }
        transitions
    }
}
