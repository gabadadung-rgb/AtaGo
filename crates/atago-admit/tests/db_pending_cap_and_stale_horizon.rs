//! PostgreSQL integration tests for ADR-0118 item 1.2 (migration 0018):
//! 1. 90-day grace horizon promoting `STALE` devices permanently to `REVOKED`
//! 2. Two-layer `PENDING_CAUSAL` cap (`max_pending_per_tenant` in worker -> `PENDING_CAPACITY_EXCEEDED`,
//!    and 10,000-row hard guard in `atago.apply_admitted()`)
//! 3. `U3` (`sync_inbox`) stuck-row detection and `STUCK_ALARM` transition emission.
//!
//! Run through `scripts/test_db_worker.sh` with `--test-threads=1`.

mod common;
mod production_fixture;

use std::cell::Cell;

use atago_admit::apply::{AdmittedEvent, QUARANTINE_REASON_PENDING_CAPACITY};
use atago_admit::batch_ports::{RejectLog, ServerClock};
use atago_admit::error::WorkerError;
use atago_admit::inbox::InboxRow;
use atago_admit::outcome::ApplyFailure;
use atago_admit::owner_keys::TrustedOwnerKeys;
use atago_admit::pending_alarm::PendingAlarmTracker;
use atago_admit::process::apply_event_with_retry;
use atago_admit::process_batch::{process_batch, BatchDeps, BatchReport};
use atago_admit::process_event::{Completion, EventResult};
use atago_admit::round_log::RoundLogger;
use atago_admit::session::{begin_worker_tx, WorkerSession};
use atago_admit::stale_horizon::expire_stale_devices;
use atago_admit::stuck_alarm::{read_stuck_stats, StuckAlarmTracker};
use atago_admit::tenant_loop::{RoundReport, TenantBatchOutcome};
use atago_admit::worker_config::{PendingAlarmThresholds, StuckAlarmThresholds};
use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::decision::Decision;
use atago_core::device_head::next_device_head;
use atago_core::ids::{DeviceId, EventId, Hash32};
use atago_core::journal_rows::JournalRow;
use atago_core::preimage::device_preimage;
use atago_core::type_registry::{StepUpPolicy, TypeRegistry};
use ed25519_dalek::SigningKey;
use postgres::Client;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const MICROS_PER_SEC: i64 = 1_000_000;
const DAY_SECS: i64 = 86_400;
const SQLSTATE_RAISE: &str = "P0001";

struct FixedClock {
    now_us: Cell<i64>,
}

impl ServerClock for FixedClock {
    fn now_micros(&self) -> Result<i64, WorkerError> {
        Ok(self.now_us.get())
    }
}

struct FixedOwnerKeys([u8; 32]);

impl TrustedOwnerKeys for FixedOwnerKeys {
    fn owner_pub(&self, _tenant_id: &[u8; 16]) -> Result<Option<[u8; 32]>, WorkerError> {
        Ok(Some(self.0))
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

fn nib(c: u8) -> Result<u8, Box<dyn std::error::Error>> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(format!("invalid hex digit {c:#x}").into()),
    }
}

fn decode_hex(text: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if !text.len().is_multiple_of(2) {
        return Err("odd-length hex".into());
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        out.push((nib(bytes[i])? << 4) | nib(bytes[i + 1])?);
        i += 2;
    }
    Ok(out)
}

fn hex_array<const N: usize>(text: &str) -> Result<[u8; N], Box<dyn std::error::Error>> {
    Ok(<[u8; N]>::try_from(decode_hex(text)?.as_slice())?)
}

fn r91_inbox() -> Result<InboxRow, Box<dyn std::error::Error>> {
    Ok(InboxRow {
        tenant_id: hex_array(production_fixture::TENANT_ID_HEX)?,
        event_id: hex_array(production_fixture::R91_EVENT_ID_HEX)?,
        device_id: hex_array(production_fixture::DEVICE_ID_HEX)?,
        prev_hash: [0u8; 32],
        occurred_at_us: production_fixture::OCCURRED_AT_US,
        payload: decode_hex(production_fixture::R91_PAYLOAD_HEX)?,
        sig_ed25519: hex_array(production_fixture::R91_SIG_DEVICE_HEX)?,
        sig_mldsa65: decode_hex(production_fixture::R91_SIG_MLDSA_HEX)?,
        sig_actor_ed25519: hex_array(production_fixture::R91_SIG_ACTOR_HEX)?,
        approver_actor_id: None,
        sig_approver_ed25519: None,
    })
}

fn seed_production_fixture(
    admin: &mut Client,
    branch: u8,
) -> Result<WorkerSession, Box<dyn std::error::Error>> {
    let tenant = hex_array::<16>(production_fixture::TENANT_ID_HEX)?;
    let device = hex_array::<16>(production_fixture::DEVICE_ID_HEX)?;
    let actor = hex_array::<16>(production_fixture::ACTOR_ID_HEX)?;
    let session_id = common::id(common::KIND_SESSION, tenant[15], 0, branch);
    let cert_id = common::id(0xCE, tenant[15], 0, branch);

    let tb: &[u8] = &tenant;
    let db: &[u8] = &device;
    let ab: &[u8] = &actor;
    let sb: &[u8] = &session_id;
    let cb: &[u8] = &cert_id;

    admin.batch_execute(
        "TRUNCATE atago.append_only_ledger, atago.ledger_entries,          atago.pending_causal_events, atago.quarantined_deltas,          atago.tenant_chain_heads, atago.sync_inbox CASCADE",
    )?;

    admin.execute(
        "INSERT INTO atago.tenants (tenant_id, name)          VALUES (encode($1::bytea, 'hex')::uuid, 'ADR-0118 fixture tenant')          ON CONFLICT (tenant_id) DO NOTHING",
        &[&tb],
    )?;

    let seal_pub = SigningKey::from_bytes(&common::SEAL_SEED)
        .verifying_key()
        .to_bytes();
    let spb: &[u8] = &seal_pub;
    admin.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub) VALUES ($1, $2)          ON CONFLICT (key_id) DO NOTHING",
        &[&common::SEAL_KEY_ID, &spb],
    )?;

    let dev_pub = hex_array::<32>(production_fixture::DEVICE_PUB_HEX)?;
    let mldsa = decode_hex(production_fixture::MLDSA_PUBLIC_KEY_HEX)?;
    let dp: &[u8] = &dev_pub;
    let mb: &[u8] = &mldsa;
    admin.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub,          status, lease_expires_at)          VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4,                  'ACTIVE', now() + interval '1 day')          ON CONFLICT (tenant_id, device_id) DO UPDATE SET              ed25519_pub = EXCLUDED.ed25519_pub,              mldsa65_pub = EXCLUDED.mldsa65_pub,              status = 'ACTIVE',              lease_expires_at = EXCLUDED.lease_expires_at,              device_head_hash = atago.zero_hash32()",
        &[&tb, &db, &dp, &mb],
    )?;

    let actor_pub = hex_array::<32>(production_fixture::ACTOR_PUB_HEX)?;
    let ap: &[u8] = &actor_pub;
    admin.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status)          VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE')          ON CONFLICT (tenant_id, actor_id) DO UPDATE SET ed25519_pub = EXCLUDED.ed25519_pub",
        &[&tb, &ab, &ap],
    )?;

    let cert_cbor = decode_hex(production_fixture::CERT_HEX)?;
    let cert_sig = hex_array::<64>(production_fixture::CERT_SIG_HEX)?;
    let ccb: &[u8] = &cert_cbor;
    let csb: &[u8] = &cert_sig;
    admin.execute(
        "INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, cert_cbor,          owner_sig_ed25519, issued_at)          VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,                  encode($3::bytea, 'hex')::uuid, $4, $5, now())          ON CONFLICT (tenant_id, cert_id) DO NOTHING",
        &[&tb, &cb, &ab, &ccb, &csb],
    )?;

    admin.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name,          expires_at)          VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,                  encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'WORKER',                  now() + interval '1 hour')          ON CONFLICT (session_id) DO NOTHING",
        &[&sb, &tb, &db, &ab],
    )?;

    Ok(WorkerSession {
        session_id,
        tenant_id: tenant,
    })
}

fn insert_inbox_row(admin: &mut Client, inbox: &InboxRow, received_us: i64) -> TestResult {
    let t: &[u8] = &inbox.tenant_id;
    let e: &[u8] = &inbox.event_id;
    let d: &[u8] = &inbox.device_id;
    let p: &[u8] = &inbox.prev_hash;
    let pl: &[u8] = &inbox.payload;
    let sd: &[u8] = &inbox.sig_ed25519;
    let sm: &[u8] = &inbox.sig_mldsa65;
    let sa: &[u8] = &inbox.sig_actor_ed25519;
    admin.execute(
        "INSERT INTO atago.sync_inbox (tenant_id, event_id, device_id, device_prev_hash,          occurred_at_us, payload, sig_ed25519, sig_mldsa65, sig_actor_ed25519, received_at)          VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,                  encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7, $8, $9,                  timestamptz 'epoch' + $10::bigint * interval '1 microsecond')",
        &[
            &t,
            &e,
            &d,
            &p,
            &inbox.occurred_at_us,
            &pl,
            &sd,
            &sm,
            &sa,
            &received_us,
        ],
    )?;
    Ok(())
}

fn adr0118_id(kind: u8, tag: u16, seq: u16) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0] = 0x01;
    out[1] = 0x9A;
    out[2] = 0x01;
    out[3] = 0x18;
    out[4] = kind;
    out[12..14].copy_from_slice(&tag.to_be_bytes());
    out[14..16].copy_from_slice(&seq.to_be_bytes());
    out
}

fn seed_adr0118_fixture(
    admin: &mut postgres::Client,
    tag: u16,
) -> Result<(atago_admit::session::WorkerSession, [u8; 16]), Box<dyn std::error::Error>> {
    let tenant_id = adr0118_id(0x01, tag, 0);
    let device_id = adr0118_id(0x02, tag, 0);
    let session_id = adr0118_id(0x03, tag, 0);
    let tb: &[u8] = &tenant_id;
    let db: &[u8] = &device_id;
    let sb: &[u8] = &session_id;
    let dev_pub = [0x01_u8; 32];
    let dpb: &[u8] = &dev_pub;

    admin.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, 'ADR-0118 test tenant')",
        &[&tb],
    )?;
    admin.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, lease_expires_at)          VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, now() + interval '1 day')",
        &[&tb, &db, &dpb],
    )?;
    admin.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at)          VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, 'WORKER', now() + interval '1 hour')",
        &[&sb, &tb, &db],
    )?;

    Ok((
        atago_admit::session::WorkerSession {
            session_id,
            tenant_id,
        },
        device_id,
    ))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn stale_device_promoted_permanently_to_revoked_after_90_day_horizon() -> TestResult {
    let mut admin = common::connect_superuser()?;
    let (session_a, dev_a) = seed_adr0118_fixture(&mut admin, 1)?;
    let (session_b, dev_b) = seed_adr0118_fixture(&mut admin, 2)?;
    let mut worker = common::connect_worker()?;

    let lease_expired_sec: i64 = 1_700_000_000;
    let lease_expired_f64 = lease_expired_sec as f64;
    let tb_a: &[u8] = &session_a.tenant_id;
    let tb_b: &[u8] = &session_b.tenant_id;
    let db_a: &[u8] = &dev_a;
    let db_b: &[u8] = &dev_b;

    admin.execute(
        "UPDATE atago.tenant_devices          SET status = 'STALE', lease_expires_at = to_timestamp($3::double precision)          WHERE tenant_id = encode($1::bytea, 'hex')::uuid            AND device_id = encode($2::bytea, 'hex')::uuid",
        &[&tb_a, &db_a, &lease_expired_f64],
    )?;
    admin.execute(
        "UPDATE atago.tenant_devices          SET status = 'STALE', lease_expires_at = to_timestamp($3::double precision)          WHERE tenant_id = encode($1::bytea, 'hex')::uuid            AND device_id = encode($2::bytea, 'hex')::uuid",
        &[&tb_b, &db_b, &lease_expired_f64],
    )?;

    // 89 days after lease_expires_at: still within 90-day grace horizon -> remains STALE.
    let at_89_days_us = (lease_expired_sec + 89 * DAY_SECS) * MICROS_PER_SEC;
    assert_eq!(
        expire_stale_devices(&mut worker, &session_a, at_89_days_us)?,
        0
    );
    let status_89: String = admin
        .query_one(
            "SELECT status FROM atago.tenant_devices              WHERE tenant_id = encode($1::bytea, 'hex')::uuid                AND device_id = encode($2::bytea, 'hex')::uuid",
            &[&tb_a, &db_a],
        )?
        .try_get(0)?;
    assert_eq!(status_89, "STALE");

    // At exactly 90 days: promoted permanently to REVOKED via process_batch() for Tenant A; Tenant B untouched.
    let at_90_days_us = (lease_expired_sec + 90 * DAY_SECS) * MICROS_PER_SEC;
    let clock = FixedClock {
        now_us: Cell::new(at_90_days_us),
    };
    let keys = FixedOwnerKeys([0u8; 32]);
    let signer = common::TestSigner::new();
    let registry = TypeRegistry::new();
    let reject_log = DiscardRejectLog;
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &signer,
        registry: &registry,
        clock: &clock,
        log: &reject_log,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: 1_000,
        stuck_alarm: StuckAlarmThresholds { max_age_secs: 300 },
    };
    let batch_report = process_batch(&mut worker, &session_a, "worker-stale", &deps)?;
    assert_eq!(batch_report.claimed, 0);
    assert_eq!(
        expire_stale_devices(&mut worker, &session_a, at_90_days_us)?,
        0
    );

    let row_a = admin.query_one(
        "SELECT status, revoked_at IS NOT NULL FROM atago.tenant_devices          WHERE tenant_id = encode($1::bytea, 'hex')::uuid            AND device_id = encode($2::bytea, 'hex')::uuid",
        &[&tb_a, &db_a],
    )?;
    let status_a: String = row_a.try_get(0)?;
    let has_revoked_at: bool = row_a.try_get(1)?;
    assert_eq!(status_a, "REVOKED");
    assert!(has_revoked_at);

    let status_b: String = admin
        .query_one(
            "SELECT status FROM atago.tenant_devices              WHERE tenant_id = encode($1::bytea, 'hex')::uuid                AND device_id = encode($2::bytea, 'hex')::uuid",
            &[&tb_b, &db_b],
        )?
        .try_get(0)?;
    assert_eq!(status_b, "STALE");

    // Ordinary heartbeat lease renewal cannot revive a REVOKED device (must use Path B).
    let renewed = admin.execute(
        "UPDATE atago.tenant_devices          SET status = 'ACTIVE', lease_expires_at = now() + interval '1 day'          WHERE tenant_id = encode($1::bytea, 'hex')::uuid            AND device_id = encode($2::bytea, 'hex')::uuid            AND status = 'STALE'",
        &[&tb_a, &db_a],
    )?;
    assert_eq!(renewed, 0);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn worker_cap_quarantines_overflow_and_sql_hard_cap_blocks_above_10000() -> TestResult {
    let mut admin = common::connect_superuser()?;
    let session = seed_production_fixture(&mut admin, 0xe3)?;
    let mut worker = common::connect_worker()?;

    let tenant = hex_array::<16>(production_fixture::TENANT_ID_HEX)?;
    let device = hex_array::<16>(production_fixture::DEVICE_ID_HEX)?;
    let owner_pub = hex_array::<32>(production_fixture::OWNER_PUB_HEX)?;
    let tb: &[u8] = &tenant;
    let db: &[u8] = &device;

    // Seed 1 existing pending row so max_pending_per_tenant = 1 is already saturated.
    let existing_pending_id = common::id(common::KIND_EVENT, 0xe3, 0, 1);
    let existing_parent_id = common::id(common::KIND_EVENT, 0xe3, 9, 99);
    let epb: &[u8] = &existing_pending_id;
    let epar: &[u8] = &existing_parent_id;
    let dummy_sig = [0x01_u8; 64];
    let dsb: &[u8] = &dummy_sig;
    admin.execute(
        "INSERT INTO atago.pending_causal_events (            tenant_id, event_id, device_id, reversal_of, occurred_at_us, payload, seal_key_id, seal_sig         ) VALUES (            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,             encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid,             $5, '\x01'::bytea, $6, $7         )",
        &[
            &tb,
            &epb,
            &db,
            &epar,
            &production_fixture::OCCURRED_AT_US,
            &common::SEAL_KEY_ID,
            &dsb,
        ],
    )?;

    // Enqueue R91 (a genuine ML-DSA-65 signed reversal whose parent is absent).
    let r91 = r91_inbox()?;
    insert_inbox_row(&mut admin, &r91, production_fixture::OCCURRED_AT_US + 1)?;
    let expected_head = next_device_head(&device_preimage(
        &DeviceId::from_bytes(r91.device_id),
        &EventId::from_bytes(r91.event_id),
        &Hash32::from_bytes(r91.prev_hash),
        r91.occurred_at_us,
        &r91.payload,
    ))?;

    let mut registry = TypeRegistry::new();
    registry.register_with_policy("sale", &[1], StepUpPolicy::NotRequired)?;

    let clock = FixedClock {
        now_us: Cell::new(production_fixture::OCCURRED_AT_US + 10 * MICROS_PER_SEC),
    };
    let keys = FixedOwnerKeys(owner_pub);
    let signer = common::TestSigner::new();
    let reject_log = DiscardRejectLog;
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &signer,
        registry: &registry,
        clock: &clock,
        log: &reject_log,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: 1,
        stuck_alarm: StuckAlarmThresholds { max_age_secs: 300 },
    };

    let report = process_batch(&mut worker, &session, "worker-cap", &deps)?;
    assert_eq!(report.claimed, 1);
    assert!(matches!(
        report.events[0].result,
        EventResult::Done {
            completion: Completion::Quarantined,
            ..
        }
    ));

    let pending_count: i64 = admin
        .query_one(
            "SELECT count(*) FROM atago.pending_causal_events              WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tb],
        )?
        .try_get(0)?;
    assert_eq!(pending_count, 1);

    let r91_b: &[u8] = &r91.event_id;
    let q_reason: String = admin
        .query_one(
            "SELECT quarantine_reason FROM atago.quarantined_deltas              WHERE tenant_id = encode($1::bytea, 'hex')::uuid                AND event_id = encode($2::bytea, 'hex')::uuid",
            &[&tb, &r91_b],
        )?
        .try_get(0)?;
    assert_eq!(q_reason, QUARANTINE_REASON_PENDING_CAPACITY);

    let stored_head: Vec<u8> = admin
        .query_one(
            "SELECT device_head_hash FROM atago.tenant_devices              WHERE tenant_id = encode($1::bytea, 'hex')::uuid                AND device_id = encode($2::bytea, 'hex')::uuid",
            &[&tb, &db],
        )?
        .try_get(0)?;
    assert_eq!(stored_head, expected_head.as_bytes());

    // Layer 2 SQL hard guard: fill pending_causal_events to 10,000 rows and verify row 10,001
    // is rejected directly by atago.apply_admitted() with SQLSTATE P0001.
    admin.execute(
        "INSERT INTO atago.pending_causal_events (            tenant_id, event_id, device_id, reversal_of, occurred_at_us, payload, seal_key_id, seal_sig         )          SELECT encode($1::bytea, 'hex')::uuid, gen_random_uuid(), encode($2::bytea, 'hex')::uuid,                 encode($3::bytea, 'hex')::uuid, $4, '\x01'::bytea, $5, $6          FROM generate_series(1, 9999)",
        &[
            &tb,
            &db,
            &epar,
            &production_fixture::OCCURRED_AT_US,
            &common::SEAL_KEY_ID,
            &dsb,
        ],
    )?;
    let full_count: i64 = admin
        .query_one(
            "SELECT count(*) FROM atago.pending_causal_events              WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tb],
        )?
        .try_get(0)?;
    assert_eq!(full_count, 10_000);

    let mut overflow_inbox = common::inbox_row(0xe3, 250);
    overflow_inbox.tenant_id = tenant;
    overflow_inbox.device_id = device;
    let empty_rows: Vec<JournalRow> = Vec::new();
    let overflow_event = AdmittedEvent {
        journal_policy: atago_core::type_registry::JournalPolicy::Required,
        decision: Decision::PendingCausal,
        inbox: &overflow_inbox,
        new_device_head: Some(common::new_head(&overflow_inbox)),
        reversal_of: Some(EventId::from_bytes(existing_parent_id)),
        quarantine_reason: None,
        rows: &empty_rows,
    };
    let err = apply_event_with_retry(&mut worker, &session, &overflow_event, &signer)
        .expect_err("SQL hard guard must block 10,001st pending row");
    match err {
        ApplyFailure::Worker(WorkerError::DatabaseOther { sqlstate }) => {
            assert_eq!(sqlstate, SQLSTATE_RAISE);
        }
        other => panic!("expected SQLSTATE P0001 DatabaseOther, got {other:?}"),
    }
    let after_count: i64 = admin
        .query_one(
            "SELECT count(*) FROM atago.pending_causal_events              WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tb],
        )?
        .try_get(0)?;
    assert_eq!(after_count, 10_000);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn stuck_inbox_stats_enforce_rls_and_emit_alarm_and_recovery() -> TestResult {
    let mut admin = common::connect_superuser()?;
    let (session_a, dev_a) = seed_adr0118_fixture(&mut admin, 3)?;
    let (session_b, dev_b) = seed_adr0118_fixture(&mut admin, 4)?;
    let mut worker = common::connect_worker()?;

    let tb_a: &[u8] = &session_a.tenant_id;
    let tb_b: &[u8] = &session_b.tenant_id;
    let db_a: &[u8] = &dev_a;
    let db_b: &[u8] = &dev_b;
    let ev_a = adr0118_id(0x04, 3, 1);
    let ev_b = adr0118_id(0x04, 4, 1);
    let eb_a: &[u8] = &ev_a;
    let eb_b: &[u8] = &ev_b;
    let prev = [0u8; 32];
    let phb: &[u8] = &prev;
    let payload = [0xA1_u8, 0x01];
    let plb: &[u8] = &payload;
    let sig64 = [0u8; 64];
    let sb: &[u8] = &sig64;
    let sig_pq = vec![0u8; 3309];
    let spqb: &[u8] = &sig_pq;

    // Tenant B has a 450s-old stuck row that must never leak to Tenant A.
    admin.execute(
        "INSERT INTO atago.sync_inbox (            tenant_id, event_id, device_id, device_prev_hash, occurred_at_us, payload,             sig_ed25519, sig_mldsa65, sig_actor_ed25519, received_at         ) VALUES (            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,             encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7, $8, $7, to_timestamp(100.0)         )",
        &[
            &tb_b,
            &eb_b,
            &db_b,
            &phb,
            &common::BASE_OCCURRED_AT_US,
            &plb,
            &sb,
            &spqb,
        ],
    )?;
    // Tenant A has a 350s-old stuck row.
    admin.execute(
        "INSERT INTO atago.sync_inbox (            tenant_id, event_id, device_id, device_prev_hash, occurred_at_us, payload,             sig_ed25519, sig_mldsa65, sig_actor_ed25519, received_at         ) VALUES (            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,             encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7, $8, $7, to_timestamp(200.0)         )",
        &[
            &tb_a,
            &eb_a,
            &db_a,
            &phb,
            &common::BASE_OCCURRED_AT_US,
            &plb,
            &sb,
            &spqb,
        ],
    )?;

    let thresholds = StuckAlarmThresholds { max_age_secs: 300 };
    let now_us = 550 * MICROS_PER_SEC;

    let stats_a = {
        let mut tx = begin_worker_tx(&mut worker, &session_a)?;
        let s = read_stuck_stats(&mut tx, now_us, &thresholds)?;
        tx.commit()?;
        s
    };
    assert_eq!(stats_a.count, 1);
    assert_eq!(stats_a.oldest_age_secs(), 350);

    let mut out = Vec::new();
    let mut logger = RoundLogger::new(
        &mut out,
        PendingAlarmTracker::new(PendingAlarmThresholds {
            max_count: 100,
            max_age_secs: 3600,
        }),
        StuckAlarmTracker::new(thresholds),
    );
    let round_alarm = RoundReport {
        processed: vec![TenantBatchOutcome {
            tenant_id: session_a.tenant_id,
            report: BatchReport {
                claimed: 0,
                events: Vec::new(),
                sweep: atago_admit::pending_sweep::SweepReport {
                    reports: Vec::new(),
                    sweep_error: None,
                },
                pending_stats: Ok(atago_admit::pending_alarm::PendingStats {
                    count: 0,
                    oldest_age_micros: None,
                }),
                stuck_stats: Ok(stats_a),
                unknown_actor_rejects: 0,
            },
        }],
        evicted: Vec::new(),
    };
    logger.log_round(&round_alarm)?;

    // Mark row processed and verify recovery transition to normal.
    admin.execute(
        "UPDATE atago.sync_inbox SET processed_at = to_timestamp(560.0)          WHERE tenant_id = encode($1::bytea, 'hex')::uuid            AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&tb_a, &eb_a],
    )?;
    let stats_after = {
        let mut tx = begin_worker_tx(&mut worker, &session_a)?;
        let s = read_stuck_stats(&mut tx, 560 * MICROS_PER_SEC, &thresholds)?;
        tx.commit()?;
        s
    };
    assert_eq!(stats_after.count, 0);

    let round_normal = RoundReport {
        processed: vec![TenantBatchOutcome {
            tenant_id: session_a.tenant_id,
            report: BatchReport {
                claimed: 0,
                events: Vec::new(),
                sweep: atago_admit::pending_sweep::SweepReport {
                    reports: Vec::new(),
                    sweep_error: None,
                },
                pending_stats: Ok(atago_admit::pending_alarm::PendingStats {
                    count: 0,
                    oldest_age_micros: None,
                }),
                stuck_stats: Ok(stats_after),
                unknown_actor_rejects: 0,
            },
        }],
        evicted: Vec::new(),
    };
    logger.log_round(&round_normal)?;

    let tenant_hex: String = session_a
        .tenant_id
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let rendered = String::from_utf8(out)?;
    let lines: Vec<&str> = rendered.lines().collect();
    assert_eq!(
        lines,
        vec![
            format!("STUCK_ALARM tenant={tenant_hex} state=alarm count=1 oldest_age_secs=350"),
            format!("STUCK_ALARM tenant={tenant_hex} state=normal count=0 oldest_age_secs=0"),
        ]
    );
    Ok(())
}
