//! Database integration tests for Step 6H-5b (ADR-0108): reading `PENDING_CAUSAL`
//! count and oldest `parked_at` under `atago_admit` + RLS, cross-tenant isolation, and
//! end-to-end alarm emission and recovery across `process_batch` + `RoundLogger`.
//! Run through `scripts/test_db_worker.sh`.

mod common;

use std::cell::Cell;

use atago_admit::batch_ports::{RejectLog, ServerClock};
use atago_admit::error::WorkerError;
use atago_admit::owner_keys::TrustedOwnerKeys;
use atago_admit::pending_alarm::{read_pending_stats, PendingAlarmTracker, PendingStats};
use atago_admit::process::apply_event_with_retry;
use atago_admit::process_batch::{process_batch, BatchDeps};
use atago_admit::round_log::RoundLogger;
use atago_admit::session::{begin_worker_tx, WorkerSession};
use atago_admit::tenant_loop::{RoundReport, TenantBatchOutcome};
use atago_admit::worker_config::PendingAlarmThresholds;
use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::decision::Decision;
use atago_core::ids::EventId;
use atago_core::journal_rows::JournalRow;
use atago_core::type_registry::{StepUpPolicy, TypeRegistry};
use common::{
    connect_superuser, connect_worker, count_rows, id, inbox_row, new_head, seed_fixture,
    tenant_id, TestSigner, KIND_EVENT,
};
use postgres::Client;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const MICROS_PER_SEC: i64 = 1_000_000;

struct FixedClock {
    now_us: Cell<i64>,
}

impl ServerClock for FixedClock {
    fn now_micros(&self) -> Result<i64, WorkerError> {
        Ok(self.now_us.get())
    }
}

struct EmptyKeys;

impl TrustedOwnerKeys for EmptyKeys {
    fn owner_pub(&self, _tenant_id: &[u8; 16]) -> Result<Option<[u8; 32]>, WorkerError> {
        Ok(None)
    }
}

struct DiscardRejectLog;

impl RejectLog for DiscardRejectLog {
    fn record_reject(
        &self,
        _tenant_id: &[u8; 16],
        _event_id: &[u8; 16],
        _code: atago_core::decision::RejectCode,
    ) -> Result<(), WorkerError> {
        Ok(())
    }
}

fn hex(id: [u8; 16]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

fn park_pending(
    admin: &mut Client,
    worker: &mut Client,
    session: &WorkerSession,
    t: u8,
    seq: u8,
    parked_epoch_secs: i64,
) -> Result<[u8; 16], Box<dyn std::error::Error>> {
    let inbox = inbox_row(t, seq);
    let rows: Vec<JournalRow> = Vec::new();
    let event = atago_admit::apply::AdmittedEvent {
        journal_policy: atago_core::type_registry::JournalPolicy::Required,
        decision: Decision::PendingCausal,
        inbox: &inbox,
        new_device_head: Some(new_head(&inbox)),
        reversal_of: Some(EventId::from_bytes(id(KIND_EVENT, t, 99, 0))),
        quarantine_reason: None,
        rows: &rows,
    };
    apply_event_with_retry(worker, session, &event, &TestSigner::new())
        .map_err(|e| format!("parking failed: {e:?}"))?;

    let tb: &[u8] = &session.tenant_id;
    let eb: &[u8] = &inbox.event_id;
    let parked_secs_f64 = parked_epoch_secs as f64;
    admin.execute(
        "UPDATE atago.pending_causal_events          SET parked_at = to_timestamp($3::double precision)          WHERE tenant_id = encode($1::bytea, 'hex')::uuid            AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &eb, &parked_secs_f64],
    )?;
    Ok(inbox.event_id)
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn read_pending_stats_measures_oldest_age_and_enforces_tenant_isolation() -> TestResult {
    let mut admin = connect_superuser()?;
    let session_a = seed_fixture(&mut admin, 0xd1)?;
    let session_b = seed_fixture(&mut admin, 0xd2)?;
    let mut worker = connect_worker()?;

    // Empty queue returns count = 0 and oldest_age_micros = None.
    {
        let mut tx = begin_worker_tx(&mut worker, &session_a)?;
        let empty = read_pending_stats(&mut tx, 2_000 * MICROS_PER_SEC)?;
        tx.commit()?;
        assert_eq!(
            empty,
            PendingStats {
                count: 0,
                oldest_age_micros: None,
            }
        );
    }

    // Tenant B has an older pending row (parked at t=100s) that must not leak to Tenant A.
    park_pending(&mut admin, &mut worker, &session_b, 0xd2, 1, 100)?;
    // Tenant A has two rows parked at t=500s (oldest) and t=800s (newer).
    park_pending(&mut admin, &mut worker, &session_a, 0xd1, 1, 500)?;
    park_pending(&mut admin, &mut worker, &session_a, 0xd1, 2, 800)?;

    assert_eq!(count_rows(&mut admin, "pending_causal_events", 0xd1)?, 2);
    assert_eq!(count_rows(&mut admin, "pending_causal_events", 0xd2)?, 1);

    let now_us = 925 * MICROS_PER_SEC;
    let stats_a = {
        let mut tx = begin_worker_tx(&mut worker, &session_a)?;
        let s = read_pending_stats(&mut tx, now_us)?;
        tx.commit()?;
        s
    };
    assert_eq!(stats_a.count, 2);
    assert_eq!(stats_a.oldest_age_secs(), 425);

    let stats_b = {
        let mut tx = begin_worker_tx(&mut worker, &session_b)?;
        let s = read_pending_stats(&mut tx, now_us)?;
        tx.commit()?;
        s
    };
    assert_eq!(stats_b.count, 1);
    assert_eq!(stats_b.oldest_age_secs(), 825);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn batch_and_logger_emit_alarm_on_threshold_and_recovery_when_cleared() -> TestResult {
    let mut admin = connect_superuser()?;
    let session = seed_fixture(&mut admin, 0xd3)?;
    let mut worker = connect_worker()?;

    let mut registry = TypeRegistry::new();
    registry.register_with_policy("sale", &[1], StepUpPolicy::NotRequired)?;
    let owner_keys = EmptyKeys;
    let signer = TestSigner::new();
    let clock = FixedClock {
        now_us: Cell::new(1_000 * MICROS_PER_SEC),
    };
    let deps = BatchDeps {
        owner_keys: &owner_keys,
        signer: &signer,
        registry: &registry,
        clock: &clock,
        log: &DiscardRejectLog,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };

    let thresholds = PendingAlarmThresholds {
        max_count: 2,
        max_age_secs: 300,
    };
    let mut out = Vec::new();
    let mut logger = RoundLogger::new(
        &mut out,
        PendingAlarmTracker::new(thresholds),
        atago_admit::stuck_alarm::StuckAlarmTracker::new(
            atago_admit::worker_config::StuckAlarmThresholds { max_age_secs: 300 },
        ),
    );

    // Park 2 pendings at t=900s; at now=1000s count reaches max_count (2).
    park_pending(&mut admin, &mut worker, &session, 0xd3, 1, 900)?;
    park_pending(&mut admin, &mut worker, &session, 0xd3, 2, 950)?;

    let report1 = process_batch(&mut worker, &session, "w-alarm", &deps)?;
    logger.log_round(&RoundReport {
        processed: vec![TenantBatchOutcome {
            tenant_id: session.tenant_id,
            report: report1,
        }],
        evicted: Vec::new(),
    })?;

    // Second pass at now=1010s stays in Alarm(Count) -> suppressed.
    clock.now_us.set(1_010 * MICROS_PER_SEC);
    let report2 = process_batch(&mut worker, &session, "w-alarm", &deps)?;
    logger.log_round(&RoundReport {
        processed: vec![TenantBatchOutcome {
            tenant_id: session.tenant_id,
            report: report2,
        }],
        evicted: Vec::new(),
    })?;

    // Clear pendings for this tenant, then run pass -> emits recovery to normal.
    let tb: &[u8] = &tenant_id(0xd3);
    admin.execute(
        "DELETE FROM atago.pending_causal_events WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
        &[&tb],
    )?;

    clock.now_us.set(1_020 * MICROS_PER_SEC);
    let report3 = process_batch(&mut worker, &session, "w-alarm", &deps)?;
    logger.log_round(&RoundReport {
        processed: vec![TenantBatchOutcome {
            tenant_id: session.tenant_id,
            report: report3,
        }],
        evicted: Vec::new(),
    })?;

    let text = String::from_utf8(out)?;
    let lines: Vec<&str> = text.lines().collect();
    let t_hex = hex(session.tenant_id);
    assert_eq!(
        lines,
        vec![
            format!("PENDING_ALARM tenant={t_hex} state=alarm trigger=count count=2 oldest_age_secs=100"),
            format!("PENDING_ALARM tenant={t_hex} state=normal count=0 oldest_age_secs=0"),
        ]
    );
    Ok(())
}
