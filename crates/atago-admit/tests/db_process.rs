//! Database tests for the 6D-3 batch loop (Step 6D-3, ADR-0085).
//!
//! Run through scripts/test_db_worker.sh. These tests are ignored during ordinary
//! `cargo test` because they need an isolated temporary PostgreSQL cluster with the
//! `atago_ed25519` extension. **Requires `--test-threads=1`** because
//! `reset_fixture_tenant` truncates shared tables.
//!
//! Proves the pipeline `claim -> gather_material -> admit -> plan_disposition -> apply
//! -> mark_processed` against the recorded Production fixture (ADR-0085 keputusan 4).

mod production_fixture;

use atago_admit::apply_plan::{plan_disposition, Disposition};
use atago_admit::batch_ports::{RejectLog, ServerClock};
use atago_admit::error::WorkerError;
use atago_admit::inbox::{InboxRow, MarkOutcome};
use atago_admit::outcome::ApplyOutcome;
use atago_admit::owner_keys::TrustedOwnerKeys;
use atago_admit::process::apply_event_with_retry;
use atago_admit::process_batch::{process_batch, BatchDeps};
use atago_admit::process_event::{Completion, EventResult, StuckReason};
use atago_admit::session::WorkerSession;
use atago_admit::signer::SealSigner;
use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::decision::{
    AdmitOutcome, Decision, QuarantineReason as CoreQuarantineReason, RejectCode,
};
use atago_core::device_head::next_device_head;
use atago_core::ids::{DeviceId, EventId, Hash32};
use atago_core::preimage::device_preimage;
use atago_core::type_registry::{StepUpPolicy, TypeRegistry};
use ed25519_dalek::{Signer, SigningKey};
use postgres::{Client, NoTls};
use std::cell::{Cell, RefCell};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SEAL_KEY_ID: &str = "test-seal-6d3";
const SEAL_SEED: [u8; 32] = [7u8; 32];
const WORKER_ID: &str = "worker-6d3";
const DEFAULT_RECEIVED_US: i64 = 1_700_000_000_000_000;

// ---------- helpers ----------

fn connect_superuser() -> Result<Client, Box<dyn std::error::Error>> {
    let url = std::env::var("ATAGO_TEST_DATABASE_URL")?;
    Ok(Client::connect(&url, NoTls)?)
}

fn connect_worker() -> Result<Client, Box<dyn std::error::Error>> {
    let mut c = connect_superuser()?;
    c.batch_execute("SET ROLE atago_admit")?;
    Ok(c)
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

fn unique_id(kind: u8, tenant_byte: u8, n: u8, k: u8) -> [u8; 16] {
    let mut b = [tenant_byte; 16];
    b[0] = kind;
    b[14] = n;
    b[15] = k;
    b
}

fn c1_inbox() -> Result<InboxRow, Box<dyn std::error::Error>> {
    Ok(InboxRow {
        tenant_id: hex_array(production_fixture::TENANT_ID_HEX)?,
        event_id: hex_array(production_fixture::C1_EVENT_ID_HEX)?,
        device_id: hex_array(production_fixture::DEVICE_ID_HEX)?,
        prev_hash: [0u8; 32],
        occurred_at_us: production_fixture::OCCURRED_AT_US,
        payload: decode_hex(production_fixture::C1_PAYLOAD_HEX)?,
        sig_ed25519: hex_array(production_fixture::C1_SIG_DEVICE_HEX)?,
        sig_mldsa65: decode_hex(production_fixture::C1_SIG_MLDSA_HEX)?,
        sig_actor_ed25519: hex_array(production_fixture::C1_SIG_ACTOR_HEX)?,
        approver_actor_id: None,
        sig_approver_ed25519: None,
    })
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
        "INSERT INTO atago.sync_inbox (tenant_id, event_id, device_id, device_prev_hash, \
         occurred_at_us, payload, sig_ed25519, sig_mldsa65, sig_actor_ed25519, received_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                 encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7, $8, $9, \
                 timestamptz 'epoch' + $10::bigint * interval '1 microsecond')",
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

fn reset_fixture_tenant(admin: &mut Client) -> TestResult {
    admin.batch_execute(
        "TRUNCATE atago.append_only_ledger, atago.ledger_entries, \
         atago.pending_causal_events, atago.quarantined_deltas, \
         atago.tenant_chain_heads, atago.sync_inbox CASCADE",
    )?;
    let tenant = hex_array::<16>(production_fixture::TENANT_ID_HEX)?;
    let t: &[u8] = &tenant;
    admin.execute(
        "UPDATE atago.tenant_devices SET device_head_hash = atago.zero_hash32() \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
        &[&t],
    )?;
    Ok(())
}

fn seed_fixture_tenant(
    admin: &mut Client,
    branch: u8,
) -> Result<WorkerSession, Box<dyn std::error::Error>> {
    let tenant = hex_array::<16>(production_fixture::TENANT_ID_HEX)?;
    let device = hex_array::<16>(production_fixture::DEVICE_ID_HEX)?;
    let actor = hex_array::<16>(production_fixture::ACTOR_ID_HEX)?;
    let session_id = unique_id(0x5E, tenant[15], 0, branch);
    let cert_id = unique_id(0xCE, tenant[15], 0, branch);

    let tb: &[u8] = &tenant;
    let db: &[u8] = &device;
    let ab: &[u8] = &actor;
    let sb: &[u8] = &session_id;
    let cb: &[u8] = &cert_id;

    admin.execute(
        "INSERT INTO atago.tenants (tenant_id, name) \
         VALUES (encode($1::bytea, 'hex')::uuid, '6D-3 fixture tenant') \
         ON CONFLICT (tenant_id) DO NOTHING",
        &[&tb],
    )?;

    let seal_pub = SigningKey::from_bytes(&SEAL_SEED)
        .verifying_key()
        .to_bytes();
    let spb: &[u8] = &seal_pub;
    admin.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub) VALUES ($1, $2) \
         ON CONFLICT (key_id) DO NOTHING",
        &[&SEAL_KEY_ID, &spb],
    )?;

    let dev_pub = hex_array::<32>(production_fixture::DEVICE_PUB_HEX)?;
    let mldsa = decode_hex(production_fixture::MLDSA_PUBLIC_KEY_HEX)?;
    let dp: &[u8] = &dev_pub;
    let mb: &[u8] = &mldsa;
    admin.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, \
         status, lease_expires_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, \
                 'ACTIVE', now() + interval '1 day') \
         ON CONFLICT (tenant_id, device_id) DO UPDATE SET \
             ed25519_pub = EXCLUDED.ed25519_pub, \
             mldsa65_pub = EXCLUDED.mldsa65_pub, \
             status = EXCLUDED.status, \
             device_head_hash = EXCLUDED.device_head_hash",
        &[&tb, &db, &dp, &mb],
    )?;

    let actor_pub = hex_array::<32>(production_fixture::ACTOR_PUB_HEX)?;
    let ap: &[u8] = &actor_pub;
    admin.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE') \
         ON CONFLICT (tenant_id, actor_id) DO UPDATE SET ed25519_pub = EXCLUDED.ed25519_pub",
        &[&tb, &ab, &ap],
    )?;

    let cert_cbor = decode_hex(production_fixture::CERT_HEX)?;
    let cert_sig = hex_array::<64>(production_fixture::CERT_SIG_HEX)?;
    let ccb: &[u8] = &cert_cbor;
    let csb: &[u8] = &cert_sig;
    admin.execute(
        "INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, cert_cbor, \
         owner_sig_ed25519, issued_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                 encode($3::bytea, 'hex')::uuid, $4, $5, now()) \
         ON CONFLICT (tenant_id, cert_id) DO NOTHING",
        &[&tb, &cb, &ab, &ccb, &csb],
    )?;

    admin.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, \
         expires_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                 encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'WORKER', \
                 now() + interval '1 hour') \
         ON CONFLICT (session_id) DO NOTHING",
        &[&sb, &tb, &db, &ab],
    )?;

    Ok(WorkerSession {
        session_id,
        tenant_id: tenant,
    })
}

// ---------- mocks ----------

struct TestSigner {
    key: SigningKey,
}

impl SealSigner for TestSigner {
    fn key_id(&self) -> &str {
        SEAL_KEY_ID
    }

    fn sign_seal(&self, preimage: &[u8]) -> Result<[u8; 64], WorkerError> {
        Ok(self.key.sign(preimage).to_bytes())
    }
}

fn signer() -> TestSigner {
    TestSigner {
        key: SigningKey::from_bytes(&SEAL_SEED),
    }
}

struct FixedClock(Cell<i64>);

impl ServerClock for FixedClock {
    fn now_micros(&self) -> Result<i64, atago_admit::error::WorkerError> {
        Ok(self.0.get())
    }
}

fn clock_at(micros: i64) -> FixedClock {
    FixedClock(Cell::new(micros))
}

type RejectCall = (RejectCode, [u8; 16], [u8; 16]);

struct RecordingLog {
    calls: RefCell<Vec<RejectCall>>,
    fail: bool,
}

impl RecordingLog {
    fn ok() -> Self {
        Self {
            calls: RefCell::new(Vec::new()),
            fail: false,
        }
    }
    fn failing() -> Self {
        Self {
            calls: RefCell::new(Vec::new()),
            fail: true,
        }
    }
    fn calls(&self) -> Vec<(RejectCode, [u8; 16], [u8; 16])> {
        self.calls.borrow().clone()
    }
}

impl RejectLog for RecordingLog {
    fn record_reject(
        &self,
        tenant_id: &[u8; 16],
        event_id: &[u8; 16],
        code: RejectCode,
    ) -> Result<(), WorkerError> {
        if self.fail {
            return Err(WorkerError::DatabaseUnavailable);
        }
        self.calls.borrow_mut().push((code, *tenant_id, *event_id));
        Ok(())
    }
}

struct FixedOwnerKeys([u8; 32]);

impl TrustedOwnerKeys for FixedOwnerKeys {
    fn owner_pub(&self, _t: &[u8; 16]) -> Result<Option<[u8; 32]>, WorkerError> {
        Ok(Some(self.0))
    }
}

fn fixture_owner_keys() -> Result<FixedOwnerKeys, Box<dyn std::error::Error>> {
    Ok(FixedOwnerKeys(hex_array(
        production_fixture::OWNER_PUB_HEX,
    )?))
}

fn registry_sale() -> Result<TypeRegistry, Box<dyn std::error::Error>> {
    let mut r = TypeRegistry::new();
    r.register_with_policy("sale", &[1], StepUpPolicy::NotRequired)?;
    Ok(r)
}

fn expected_device_head(inbox: &InboxRow) -> Result<Hash32, Box<dyn std::error::Error>> {
    let preimage = device_preimage(
        &DeviceId::from_bytes(inbox.device_id),
        &EventId::from_bytes(inbox.event_id),
        &Hash32::from_bytes(inbox.prev_hash),
        inbox.occurred_at_us,
        &inbox.payload,
    );
    Ok(next_device_head(&preimage)?)
}

fn device_head_hash(
    admin: &mut Client,
    tenant: &[u8; 16],
    device: &[u8; 16],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let t: &[u8] = tenant;
    let d: &[u8] = device;
    let row = admin.query_one(
        "SELECT device_head_hash FROM atago.tenant_devices \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
           AND device_id = encode($2::bytea, 'hex')::uuid",
        &[&t, &d],
    )?;
    Ok(row.try_get(0)?)
}

fn count_rows(
    admin: &mut Client,
    table: &str,
    tenant: &[u8; 16],
) -> Result<i64, Box<dyn std::error::Error>> {
    let t: &[u8] = tenant;
    let sql = format!(
        "SELECT count(*) FROM atago.{table} WHERE tenant_id = encode($1::bytea, 'hex')::uuid"
    );
    Ok(admin.query_one(sql.as_str(), &[&t])?.try_get(0)?)
}

fn processed_at_is_set(
    admin: &mut Client,
    inbox: &InboxRow,
) -> Result<bool, Box<dyn std::error::Error>> {
    let t: &[u8] = &inbox.tenant_id;
    let e: &[u8] = &inbox.event_id;
    let row = admin.query_one(
        "SELECT processed_at IS NOT NULL FROM atago.sync_inbox \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
           AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&t, &e],
    )?;
    Ok(row.try_get(0)?)
}

// ---------- tests ----------

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn reject_unregistered_type_logs_then_marks() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 1)?;
    let inbox = c1_inbox()?;
    insert_inbox_row(&mut admin, &inbox, DEFAULT_RECEIVED_US)?;

    let clock = clock_at(production_fixture::OCCURRED_AT_US);
    let log = RecordingLog::ok();
    let keys = fixture_owner_keys()?;
    let registry = TypeRegistry::new();
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &signer(),
        registry: &registry,
        clock: &clock,
        log: &log,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let mut worker = connect_worker()?;
    let report = process_batch(&mut worker, &session, WORKER_ID, &deps)?;

    assert_eq!(report.claimed, 1);
    assert_eq!(report.events.len(), 1);
    match &report.events[0].result {
        EventResult::Done {
            completion: Completion::Rejected(RejectCode::UnknownType),
            mark: MarkOutcome::Marked,
            ..
        } => {}
        other => return Err(format!("unexpected: {other:?}").into()),
    }
    let calls = log.calls();
    assert_eq!(calls.len(), 1, "exactly one reject log entry");
    assert_eq!(calls[0].0, RejectCode::UnknownType);
    assert_eq!(calls[0].1, inbox.tenant_id);
    assert_eq!(calls[0].2, inbox.event_id);
    assert!(processed_at_is_set(&mut admin, &inbox)?);
    assert_eq!(
        count_rows(&mut admin, "append_only_ledger", &inbox.tenant_id)?,
        0
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn reject_log_failure_does_not_mark_processed() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 2)?;
    let inbox = c1_inbox()?;
    insert_inbox_row(&mut admin, &inbox, DEFAULT_RECEIVED_US)?;

    let clock = clock_at(production_fixture::OCCURRED_AT_US);
    let log = RecordingLog::failing();
    let keys = fixture_owner_keys()?;
    let registry = TypeRegistry::new();
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &signer(),
        registry: &registry,
        clock: &clock,
        log: &log,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let mut worker = connect_worker()?;
    let report = process_batch(&mut worker, &session, WORKER_ID, &deps)?;

    assert_eq!(report.claimed, 1);
    match &report.events[0].result {
        EventResult::Stuck(StuckReason::LogFailed(_)) => {}
        other => return Err(format!("unexpected: {other:?}").into()),
    }
    assert!(
        !processed_at_is_set(&mut admin, &inbox)?,
        "processed_at must stay NULL when the reject log fails"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn c1_success_applies_and_moves_both_heads() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 3)?;
    let inbox = c1_inbox()?;
    insert_inbox_row(&mut admin, &inbox, DEFAULT_RECEIVED_US)?;

    let clock = clock_at(production_fixture::OCCURRED_AT_US);
    let log = RecordingLog::ok();
    let keys = fixture_owner_keys()?;
    let registry = registry_sale()?;
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &signer(),
        registry: &registry,
        clock: &clock,
        log: &log,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let mut worker = connect_worker()?;
    let report = process_batch(&mut worker, &session, WORKER_ID, &deps)?;

    assert_eq!(report.claimed, 1);
    match &report.events[0].result {
        EventResult::Done {
            completion: Completion::Applied,
            mark: MarkOutcome::Marked,
            ..
        } => {}
        other => return Err(format!("unexpected: {other:?}").into()),
    }
    let tenant = inbox.tenant_id;
    assert_eq!(count_rows(&mut admin, "append_only_ledger", &tenant)?, 1);
    assert_eq!(count_rows(&mut admin, "ledger_entries", &tenant)?, 2);
    let expected = expected_device_head(&inbox)?;
    assert_eq!(
        device_head_hash(&mut admin, &tenant, &inbox.device_id)?,
        expected.as_bytes().to_vec()
    );
    assert!(processed_at_is_set(&mut admin, &inbox)?);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn c1_replay_is_already_applied_and_head_unchanged() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 4)?;
    let inbox = c1_inbox()?;
    insert_inbox_row(&mut admin, &inbox, DEFAULT_RECEIVED_US)?;

    let clock = clock_at(production_fixture::OCCURRED_AT_US);
    let log = RecordingLog::ok();
    let keys = fixture_owner_keys()?;
    let registry = registry_sale()?;
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &signer(),
        registry: &registry,
        clock: &clock,
        log: &log,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let mut worker = connect_worker()?;
    let _ = process_batch(&mut worker, &session, WORKER_ID, &deps)?;

    let disposition = plan_disposition(
        AdmitOutcome {
            decision: Decision::AdmitLedger,
            quarantine_reason: None,
        },
        &inbox,
        &atago_core::type_registry::TypeRegistry::new(),
    )?;
    let plan = match disposition {
        Disposition::Apply(p) => p,
        _ => return Err("expected Apply plan".into()),
    };
    let event = plan.as_admitted(&inbox);
    let before = device_head_hash(&mut admin, &inbox.tenant_id, &inbox.device_id)?;
    let outcome = apply_event_with_retry(&mut worker, &session, &event, &signer())
        .map_err(|e| format!("replay failed: {e:?}"))?;
    assert_eq!(outcome, ApplyOutcome::AlreadyApplied);
    let after = device_head_hash(&mut admin, &inbox.tenant_id, &inbox.device_id)?;
    assert_eq!(before, after, "replay must not move the device head");
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn r91_pending_recorded_and_head_moved() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 5)?;
    let inbox = r91_inbox()?;
    insert_inbox_row(&mut admin, &inbox, DEFAULT_RECEIVED_US)?;

    let clock = clock_at(production_fixture::OCCURRED_AT_US);
    let log = RecordingLog::ok();
    let keys = fixture_owner_keys()?;
    let registry = registry_sale()?;
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &signer(),
        registry: &registry,
        clock: &clock,
        log: &log,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let mut worker = connect_worker()?;
    let report = process_batch(&mut worker, &session, WORKER_ID, &deps)?;

    assert_eq!(report.claimed, 1);
    match &report.events[0].result {
        EventResult::Done {
            completion: Completion::PendingRecorded,
            mark: MarkOutcome::Marked,
            ..
        } => {}
        other => return Err(format!("unexpected: {other:?}").into()),
    }
    let tenant = inbox.tenant_id;
    assert_eq!(count_rows(&mut admin, "pending_causal_events", &tenant)?, 1);
    assert_eq!(count_rows(&mut admin, "append_only_ledger", &tenant)?, 0);
    let head = device_head_hash(&mut admin, &tenant, &inbox.device_id)?;
    assert_ne!(head, vec![0u8; 32], "ADR-0083: pending must move the head");
    let expected = expected_device_head(&inbox)?;
    assert_eq!(head, expected.as_bytes().to_vec());
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn r91_replay_keeps_head_idempotent() -> TestResult {
    // NOTE: this test does NOT distinguish "with/without GET DIAGNOSTICS" because the head
    // is idempotent on a self-replay with no intervening motion. Mutant M9 is caught only
    // by code review; documented in ADR-0085.
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 6)?;
    let inbox = r91_inbox()?;

    let disposition = plan_disposition(
        AdmitOutcome {
            decision: Decision::PendingCausal,
            quarantine_reason: None,
        },
        &inbox,
        &atago_core::type_registry::TypeRegistry::new(),
    )?;
    let plan = match disposition {
        Disposition::Apply(p) => p,
        _ => return Err("expected Apply plan".into()),
    };
    let event = plan.as_admitted(&inbox);
    let mut worker = connect_worker()?;

    let first = apply_event_with_retry(&mut worker, &session, &event, &signer())
        .map_err(|e| format!("first apply: {e:?}"))?;
    assert_eq!(first, ApplyOutcome::PendingRecorded);
    let head_after_first = device_head_hash(&mut admin, &inbox.tenant_id, &inbox.device_id)?;

    let second = apply_event_with_retry(&mut worker, &session, &event, &signer())
        .map_err(|e| format!("second apply: {e:?}"))?;
    assert_eq!(second, ApplyOutcome::PendingRecorded);
    let head_after_second = device_head_hash(&mut admin, &inbox.tenant_id, &inbox.device_id)?;

    assert_eq!(
        head_after_first, head_after_second,
        "replay must not move the device head"
    );
    assert_ne!(head_after_first, vec![0u8; 32]);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn c1_quarantined_when_device_revoked_and_head_moved() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 7)?;
    let tenant = hex_array::<16>(production_fixture::TENANT_ID_HEX)?;
    let device = hex_array::<16>(production_fixture::DEVICE_ID_HEX)?;
    let t: &[u8] = &tenant;
    let d: &[u8] = &device;
    admin.execute(
        "UPDATE atago.tenant_devices SET status = 'REVOKED' \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
           AND device_id = encode($2::bytea, 'hex')::uuid",
        &[&t, &d],
    )?;

    let inbox = c1_inbox()?;
    insert_inbox_row(&mut admin, &inbox, DEFAULT_RECEIVED_US)?;
    let clock = clock_at(production_fixture::OCCURRED_AT_US);
    let log = RecordingLog::ok();
    let keys = fixture_owner_keys()?;
    let registry = registry_sale()?;
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &signer(),
        registry: &registry,
        clock: &clock,
        log: &log,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let mut worker = connect_worker()?;
    let report = process_batch(&mut worker, &session, WORKER_ID, &deps)?;

    assert_eq!(report.claimed, 1);
    match &report.events[0].result {
        EventResult::Done {
            completion: Completion::Quarantined,
            mark: MarkOutcome::Marked,
            ..
        } => {}
        other => return Err(format!("unexpected: {other:?}").into()),
    }
    assert_eq!(count_rows(&mut admin, "quarantined_deltas", &tenant)?, 1);
    assert_eq!(count_rows(&mut admin, "append_only_ledger", &tenant)?, 0);
    let head = device_head_hash(&mut admin, &tenant, &device)?;
    assert_ne!(
        head,
        vec![0u8; 32],
        "ADR-0083: quarantine must move the head"
    );
    admin.execute(
        "UPDATE atago.tenant_devices SET status = 'ACTIVE' \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
           AND device_id = encode($2::bytea, 'hex')::uuid",
        &[&t, &d],
    )?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn invalid_device_halts_only_itself() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 9)?;
    let tenant = hex_array::<16>(production_fixture::TENANT_ID_HEX)?;
    let t: &[u8] = &tenant;

    // Device A: no ML-DSA key -> read_device fails -> Stuck(Lookup(InvalidDatabaseValue)).
    let bad_device = unique_id(0xDE, tenant[15], 0x99, 0);
    let bad_pub = [0x11u8; 32];
    let bd: &[u8] = &bad_device;
    let bp: &[u8] = &bad_pub;
    admin.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, status, \
         lease_expires_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, \
                 'ACTIVE', now() + interval '1 day') \
         ON CONFLICT (tenant_id, device_id) DO UPDATE SET \
             ed25519_pub = EXCLUDED.ed25519_pub, mldsa65_pub = NULL",
        &[&t, &bd, &bp],
    )?;

    let mut bad_inbox = c1_inbox()?;
    bad_inbox.device_id = bad_device;
    bad_inbox.event_id = unique_id(0xEB, tenant[15], 0xAA, 0);
    // Old received_at so it is claimed before the good row.
    insert_inbox_row(&mut admin, &bad_inbox, DEFAULT_RECEIVED_US)?;

    let good_inbox = c1_inbox()?;
    insert_inbox_row(&mut admin, &good_inbox, DEFAULT_RECEIVED_US + 1)?;

    let clock = clock_at(production_fixture::OCCURRED_AT_US);
    let log = RecordingLog::ok();
    let keys = fixture_owner_keys()?;
    let registry = registry_sale()?;
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &signer(),
        registry: &registry,
        clock: &clock,
        log: &log,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let mut worker = connect_worker()?;
    let report = process_batch(&mut worker, &session, WORKER_ID, &deps)?;

    assert_eq!(report.claimed, 2);
    assert_eq!(report.events.len(), 2);

    assert_eq!(report.events[0].device_id, bad_device);
    match &report.events[0].result {
        EventResult::Stuck(StuckReason::Lookup(WorkerError::InvalidDatabaseValue)) => {}
        other => return Err(format!("expected Stuck(Lookup), got {other:?}").into()),
    }
    assert_eq!(report.events[1].device_id, good_inbox.device_id);
    match &report.events[1].result {
        EventResult::Done {
            completion: Completion::Applied,
            ..
        } => {}
        other => return Err(format!("expected Applied, got {other:?}").into()),
    }
    assert!(!processed_at_is_set(&mut admin, &bad_inbox)?);
    assert!(processed_at_is_set(&mut admin, &good_inbox)?);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn stuck_row_halts_rest_of_same_device() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let _session = seed_fixture_tenant(&mut admin, 11)?;
    let session = _session;
    let tenant = hex_array::<16>(production_fixture::TENANT_ID_HEX)?;
    let t: &[u8] = &tenant;

    // Bad device: mldsa65_pub = NULL. Any event from it is Stuck(Lookup(InvalidDatabaseValue)).
    let bad_device = unique_id(0xDE, tenant[15], 0x98, 0);
    let bad_pub = [0x11u8; 32];
    let bd: &[u8] = &bad_device;
    let bp: &[u8] = &bad_pub;
    admin.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, status, \
         lease_expires_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, \
                 'ACTIVE', now() + interval '1 day') \
         ON CONFLICT (tenant_id, device_id) DO UPDATE SET \
             ed25519_pub = EXCLUDED.ed25519_pub, mldsa65_pub = NULL",
        &[&t, &bd, &bp],
    )?;

    let mut bad1 = c1_inbox()?;
    bad1.device_id = bad_device;
    bad1.event_id = unique_id(0xEB, tenant[15], 0xB1, 0);
    insert_inbox_row(&mut admin, &bad1, DEFAULT_RECEIVED_US)?;

    let mut bad2 = c1_inbox()?;
    bad2.device_id = bad_device;
    bad2.event_id = unique_id(0xEB, tenant[15], 0xB2, 0);
    insert_inbox_row(&mut admin, &bad2, DEFAULT_RECEIVED_US + 1)?;

    let good = c1_inbox()?;
    insert_inbox_row(&mut admin, &good, DEFAULT_RECEIVED_US + 2)?;

    let clock = clock_at(production_fixture::OCCURRED_AT_US);
    let log = RecordingLog::ok();
    let keys = fixture_owner_keys()?;
    let registry = registry_sale()?;
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &signer(),
        registry: &registry,
        clock: &clock,
        log: &log,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let mut worker = connect_worker()?;
    let report = process_batch(&mut worker, &session, WORKER_ID, &deps)?;

    assert_eq!(report.claimed, 3);
    assert_eq!(report.events.len(), 3);
    match &report.events[0].result {
        EventResult::Stuck(StuckReason::Lookup(WorkerError::InvalidDatabaseValue)) => {}
        other => return Err(format!("event[0] should be Stuck(Lookup), got {other:?}").into()),
    }
    assert_eq!(report.events[1].device_id, bad_device);
    assert_eq!(
        report.events[1].result,
        EventResult::SkippedDeviceHalted,
        "second event from a halted device must be skipped"
    );
    match &report.events[2].result {
        EventResult::Done {
            completion: Completion::Applied,
            ..
        } => {}
        other => return Err(format!("event[2] should be Applied, got {other:?}").into()),
    }
    assert!(!processed_at_is_set(&mut admin, &bad1)?);
    assert!(!processed_at_is_set(&mut admin, &bad2)?);
    assert!(processed_at_is_set(&mut admin, &good)?);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn r91_replay_after_manual_shift_does_not_regress_head() -> TestResult {
    // ADR-0083: the UPDATE for PENDING_CAUSAL is guarded by ROW_COUNT = 1. A replay
    // (ON CONFLICT DO NOTHING) must not overwrite a head that was moved since.
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 12)?;
    let inbox = r91_inbox()?;
    let tenant = inbox.tenant_id;
    let device = inbox.device_id;

    let disposition = plan_disposition(
        AdmitOutcome {
            decision: Decision::PendingCausal,
            quarantine_reason: None,
        },
        &inbox,
        &atago_core::type_registry::TypeRegistry::new(),
    )?;
    let plan = match disposition {
        Disposition::Apply(p) => p,
        _ => return Err("expected Apply plan".into()),
    };
    let event = plan.as_admitted(&inbox);
    let mut worker = connect_worker()?;
    let first = apply_event_with_retry(&mut worker, &session, &event, &signer())
        .map_err(|e| format!("first apply: {e:?}"))?;
    assert_eq!(first, ApplyOutcome::PendingRecorded);

    let sentinel = [0xABu8; 32];
    let t: &[u8] = &tenant;
    let d: &[u8] = &device;
    let s: &[u8] = &sentinel;
    admin.execute(
        "UPDATE atago.tenant_devices SET device_head_hash = $3 \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
           AND device_id = encode($2::bytea, 'hex')::uuid",
        &[&t, &d, &s],
    )?;

    let second = apply_event_with_retry(&mut worker, &session, &event, &signer())
        .map_err(|e| format!("second apply: {e:?}"))?;
    assert_eq!(second, ApplyOutcome::PendingRecorded);
    assert_eq!(
        device_head_hash(&mut admin, &tenant, &device)?,
        sentinel.to_vec(),
        "ADR-0083: a PENDING_CAUSAL replay must not regress the head"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn quarantine_replay_after_manual_shift_does_not_regress_head() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 13)?;
    let tenant = hex_array::<16>(production_fixture::TENANT_ID_HEX)?;
    let device = hex_array::<16>(production_fixture::DEVICE_ID_HEX)?;
    let t: &[u8] = &tenant;
    let d: &[u8] = &device;
    admin.execute(
        "UPDATE atago.tenant_devices SET status = 'REVOKED' \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
           AND device_id = encode($2::bytea, 'hex')::uuid",
        &[&t, &d],
    )?;

    let inbox = c1_inbox()?;
    let disposition = plan_disposition(
        AdmitOutcome {
            decision: Decision::Quarantine,
            quarantine_reason: Some(CoreQuarantineReason::RevokedOrStaleDevice),
        },
        &inbox,
        &atago_core::type_registry::TypeRegistry::new(),
    )?;
    let plan = match disposition {
        Disposition::Apply(p) => p,
        _ => return Err("expected Apply plan".into()),
    };
    let event = plan.as_admitted(&inbox);
    let mut worker = connect_worker()?;
    let first = apply_event_with_retry(&mut worker, &session, &event, &signer())
        .map_err(|e| format!("first apply: {e:?}"))?;
    assert_eq!(first, ApplyOutcome::Quarantined);

    let sentinel = [0xCDu8; 32];
    let s: &[u8] = &sentinel;
    admin.execute(
        "UPDATE atago.tenant_devices SET device_head_hash = $3 \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
           AND device_id = encode($2::bytea, 'hex')::uuid",
        &[&t, &d, &s],
    )?;

    let second = apply_event_with_retry(&mut worker, &session, &event, &signer())
        .map_err(|e| format!("second apply: {e:?}"))?;
    assert_eq!(second, ApplyOutcome::Quarantined);
    assert_eq!(
        device_head_hash(&mut admin, &tenant, &device)?,
        sentinel.to_vec(),
        "ADR-0083: a QUARANTINE replay must not regress the head"
    );
    Ok(())
}

// ---------- 6F-2: scenario 17, the clock moved forward, through the loop (ADR-0089) ----------

const MICROS_PER_MINUTE: i64 = 60 * 1_000_000;
const MAX_CLOCK_DRIFT_US: i64 = 15 * MICROS_PER_MINUTE;
const ONE_MICROSECOND: i64 = 1;

struct ClockRun {
    admin: Client,
    inbox: InboxRow,
    report: atago_admit::process_batch::BatchReport,
    rejects: Vec<RejectCall>,
    head_before: Vec<u8>,
}

/// One pass over the recorded Production genesis event with the server clock at `clock_us`.
fn run_c1_pass_with_clock(tag: u8, clock_us: i64) -> Result<ClockRun, Box<dyn std::error::Error>> {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, tag)?;
    let inbox = c1_inbox()?;
    insert_inbox_row(&mut admin, &inbox, DEFAULT_RECEIVED_US)?;
    let head_before = device_head_hash(&mut admin, &inbox.tenant_id, &inbox.device_id)?;
    let clock = clock_at(clock_us);
    let log = RecordingLog::ok();
    let keys = fixture_owner_keys()?;
    let registry = registry_sale()?;
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &signer(),
        registry: &registry,
        clock: &clock,
        log: &log,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let mut worker = connect_worker()?;
    let report = process_batch(&mut worker, &session, WORKER_ID, &deps)?;
    Ok(ClockRun {
        admin,
        inbox,
        report,
        rejects: log.calls(),
        head_before,
    })
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn clock_forward_16_minutes_rejects_and_nothing_moves() -> TestResult {
    let at = production_fixture::OCCURRED_AT_US - MAX_CLOCK_DRIFT_US - ONE_MICROSECOND;
    let mut run = run_c1_pass_with_clock(60, at)?;

    assert_eq!(run.report.claimed, 1);
    match &run.report.events[0].result {
        EventResult::Done {
            completion: Completion::Rejected(RejectCode::ClockDrift),
            mark: MarkOutcome::Marked,
            ..
        } => {}
        other => return Err(format!("unexpected: {other:?}").into()),
    }
    assert_eq!(
        run.rejects,
        vec![(
            RejectCode::ClockDrift,
            run.inbox.tenant_id,
            run.inbox.event_id
        )]
    );
    assert!(processed_at_is_set(&mut run.admin, &run.inbox)?);
    let ledger = count_rows(&mut run.admin, "append_only_ledger", &run.inbox.tenant_id)?;
    assert_eq!(ledger, 0, "a rejected event writes no ledger row");
    let head_after = device_head_hash(&mut run.admin, &run.inbox.tenant_id, &run.inbox.device_id)?;
    assert_eq!(run.head_before, head_after, "the device head must not move");
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn clock_forward_exactly_15_minutes_is_still_applied() -> TestResult {
    let at = production_fixture::OCCURRED_AT_US + MAX_CLOCK_DRIFT_US;
    let mut run = run_c1_pass_with_clock(61, at)?;

    match &run.report.events[0].result {
        EventResult::Done {
            completion: Completion::Applied,
            mark: MarkOutcome::Marked,
            ..
        } => {}
        other => return Err(format!("unexpected: {other:?}").into()),
    }
    assert!(
        run.rejects.is_empty(),
        "nothing is rejected at the boundary"
    );
    let ledger = count_rows(&mut run.admin, "append_only_ledger", &run.inbox.tenant_id)?;
    assert_eq!(ledger, 1);
    let head_after = device_head_hash(&mut run.admin, &run.inbox.tenant_id, &run.inbox.device_id)?;
    let expected = expected_device_head(&run.inbox)?;
    assert_eq!(head_after, expected.as_bytes().to_vec());
    Ok(())
}

// ---------- 6F-2: scenario 10, chain collisions through the loop (ADR-0089) ----------

use atago_admit::apply::{ledger_event_hash, AdmittedEvent};
use atago_admit::constants::MAX_CHAIN_RETRIES;
use atago_core::journal_rows::JournalRow;
use std::collections::VecDeque;

type Rival = (InboxRow, Vec<JournalRow>);

/// Before every seal it signs, commits one rival event through a second connection. The seal
/// is made after the chain head is read and before `apply_admitted()`, which is the race that
/// SAD 7.3 item 4 is about. A rival that cannot be applied is recorded in `failure`, so it
/// can never hide as a retry.
struct RacingSigner {
    inner: TestSigner,
    client: RefCell<Client>,
    session: WorkerSession,
    rivals: RefCell<VecDeque<Rival>>,
    calls: Cell<u32>,
    failure: RefCell<Option<String>>,
}

impl SealSigner for RacingSigner {
    fn key_id(&self) -> &str {
        self.inner.key_id()
    }

    fn sign_seal(&self, preimage: &[u8]) -> Result<[u8; 64], WorkerError> {
        self.calls.set(self.calls.get() + 1);
        let next = self.rivals.borrow_mut().pop_front();
        if let Some((inbox, rows)) = next {
            let event = rival_event(&inbox, &rows);
            let mut client = self.client.borrow_mut();
            if let Err(error) =
                apply_event_with_retry(&mut client, &self.session, &event, &signer())
            {
                *self.failure.borrow_mut() = Some(format!("{error:?}"));
                return Err(WorkerError::SealSignerUnavailable);
            }
        }
        self.inner.sign_seal(preimage)
    }
}

/// A rival is an already admitted event, applied directly. Migration 0011 accepts a null
/// device head only for pending reprocessing, so the rival sends `Some(Hash32::ZERO)`: the
/// head the device starts with. The head stays where it was, and the event under test still
/// sees head zero.
fn rival_event<'a>(inbox: &'a InboxRow, rows: &'a [JournalRow]) -> AdmittedEvent<'a> {
    AdmittedEvent {
        journal_policy: atago_core::type_registry::JournalPolicy::Required,
        decision: Decision::AdmitLedger,
        inbox,
        new_device_head: Some(Hash32::ZERO),
        reversal_of: None,
        quarantine_reason: None,
        rows,
    }
}

fn rival_event_id(n: u8) -> [u8; 16] {
    let mut id = [0xE1_u8; 16];
    id[15] = n;
    id
}

fn rival_entry_id(original: [u8; 16], n: u8, index: u8) -> [u8; 16] {
    let mut id = original;
    id[0] ^= 0xFF;
    id[13] = 0x5A;
    id[14] = n;
    id[15] = index;
    id
}

fn make_rival(
    base: &InboxRow,
    rows: &[JournalRow],
    n: u8,
) -> Result<Rival, Box<dyn std::error::Error>> {
    let mut inbox = base.clone();
    inbox.event_id = rival_event_id(n);
    let mut rival_rows = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        let mut copy = row.clone();
        copy.entry_id = rival_entry_id(row.entry_id, n, u8::try_from(index)?);
        rival_rows.push(copy);
    }
    Ok((inbox, rival_rows))
}

fn c1_journal_rows(inbox: &InboxRow) -> Result<Vec<JournalRow>, Box<dyn std::error::Error>> {
    match plan_disposition(
        AdmitOutcome {
            decision: Decision::AdmitLedger,
            quarantine_reason: None,
        },
        inbox,
        &atago_core::type_registry::TypeRegistry::new(),
    )? {
        Disposition::Apply(plan) => Ok(plan.as_admitted(inbox).rows.to_vec()),
        _ => Err("expected an Apply plan".into()),
    }
}

type HashPair = (Vec<u8>, Vec<u8>);

fn ledger_hash_pair(
    admin: &mut Client,
    inbox: &InboxRow,
) -> Result<Option<HashPair>, Box<dyn std::error::Error>> {
    let t: &[u8] = &inbox.tenant_id;
    let e: &[u8] = &inbox.event_id;
    let row = admin.query_opt(
        "SELECT prev_event_hash, event_hash FROM atago.append_only_ledger \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
           AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&t, &e],
    )?;
    match row {
        Some(found) => Ok(Some((found.try_get(0)?, found.try_get(1)?))),
        None => Ok(None),
    }
}

struct RaceRun {
    admin: Client,
    inbox: InboxRow,
    rivals: Vec<InboxRow>,
    report: atago_admit::process_batch::BatchReport,
    calls: u32,
    failure: Option<String>,
    head_before: Vec<u8>,
}

/// One pass over the recorded genesis event while `rival_count` rivals each commit in front of
/// one seal attempt.
fn run_race(tag: u8, rival_count: u32) -> Result<RaceRun, Box<dyn std::error::Error>> {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, tag)?;
    let inbox = c1_inbox()?;
    insert_inbox_row(&mut admin, &inbox, DEFAULT_RECEIVED_US)?;
    let head_before = device_head_hash(&mut admin, &inbox.tenant_id, &inbox.device_id)?;
    let rows = c1_journal_rows(&inbox)?;
    let mut made = Vec::new();
    for index in 0..rival_count {
        made.push(make_rival(&inbox, &rows, u8::try_from(index)? + 1)?);
    }
    let rivals: Vec<InboxRow> = made.iter().map(|(rival, _)| rival.clone()).collect();
    let racing = RacingSigner {
        inner: signer(),
        client: RefCell::new(connect_worker()?),
        session: session.clone(),
        rivals: RefCell::new(made.into()),
        calls: Cell::new(0),
        failure: RefCell::new(None),
    };
    let clock = clock_at(production_fixture::OCCURRED_AT_US);
    let log = RecordingLog::ok();
    let keys = fixture_owner_keys()?;
    let registry = registry_sale()?;
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &racing,
        registry: &registry,
        clock: &clock,
        log: &log,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let mut worker = connect_worker()?;
    let report = process_batch(&mut worker, &session, WORKER_ID, &deps)?;
    let (calls, failure) = (racing.calls.get(), racing.failure.borrow().clone());
    Ok(RaceRun {
        admin,
        inbox,
        rivals,
        report,
        calls,
        failure,
        head_before,
    })
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn loop_retries_a_chain_collision_without_forking() -> TestResult {
    let mut run = run_race(62, 1)?;

    assert_eq!(run.failure, None, "the rival must be applicable");
    assert_eq!(run.calls, 2, "one failed attempt, one retry");
    match &run.report.events[0].result {
        EventResult::Done {
            completion: Completion::Applied,
            mark: MarkOutcome::Marked,
            ..
        } => {}
        other => return Err(format!("unexpected: {other:?}").into()),
    }
    let rival_hash = ledger_event_hash(&Hash32::ZERO, &run.rivals[0]);
    let our_hash = ledger_event_hash(&rival_hash, &run.inbox);
    let rival_stored = ledger_hash_pair(&mut run.admin, &run.rivals[0])?;
    assert_eq!(
        rival_stored,
        Some((vec![0_u8; 32], rival_hash.as_bytes().to_vec()))
    );
    let ours_stored = ledger_hash_pair(&mut run.admin, &run.inbox)?;
    assert_eq!(
        ours_stored,
        Some((rival_hash.as_bytes().to_vec(), our_hash.as_bytes().to_vec()))
    );
    let ledger = count_rows(&mut run.admin, "append_only_ledger", &run.inbox.tenant_id)?;
    assert_eq!(ledger, 2, "a retry must never leave a fork");
    assert!(processed_at_is_set(&mut run.admin, &run.inbox)?);
    let head = device_head_hash(&mut run.admin, &run.inbox.tenant_id, &run.inbox.device_id)?;
    assert_eq!(head, expected_device_head(&run.inbox)?.as_bytes().to_vec());
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn loop_marks_stuck_when_every_chain_attempt_forks() -> TestResult {
    let attempts = u32::from(MAX_CHAIN_RETRIES) + 1;
    let mut run = run_race(63, attempts)?;

    assert_eq!(run.failure, None, "every rival must be applicable");
    assert_eq!(run.calls, attempts);
    match &run.report.events[0].result {
        EventResult::Stuck(StuckReason::RetriesExhausted) => {}
        other => return Err(format!("unexpected: {other:?}").into()),
    }
    assert!(
        !processed_at_is_set(&mut run.admin, &run.inbox)?,
        "a stuck row is not marked"
    );
    assert_eq!(ledger_hash_pair(&mut run.admin, &run.inbox)?, None);
    let ledger = count_rows(&mut run.admin, "append_only_ledger", &run.inbox.tenant_id)?;
    assert_eq!(
        ledger,
        i64::from(attempts),
        "only the rivals are in the ledger"
    );
    let head = device_head_hash(&mut run.admin, &run.inbox.tenant_id, &run.inbox.device_id)?;
    assert_eq!(
        head, run.head_before,
        "an exhausted retry must not move the device head"
    );
    Ok(())
}

// ---------- 6F-2: scenario 11, replay after a crash, through the loop (ADR-0089) ----------

fn pass_once(
    session: &WorkerSession,
    log: &RecordingLog,
) -> Result<atago_admit::process_batch::BatchReport, Box<dyn std::error::Error>> {
    let clock = clock_at(production_fixture::OCCURRED_AT_US);
    let keys = fixture_owner_keys()?;
    let registry = registry_sale()?;
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &signer(),
        registry: &registry,
        clock: &clock,
        log,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let mut worker = connect_worker()?;
    Ok(process_batch(&mut worker, session, WORKER_ID, &deps)?)
}

/// A worker that died after `apply_admitted()` committed and before `mark_processed`: the
/// event is in the ledger, and the row is claimable again once its claim goes stale.
fn simulate_crash_before_mark(admin: &mut Client, inbox: &InboxRow) -> TestResult {
    let t: &[u8] = &inbox.tenant_id;
    let e: &[u8] = &inbox.event_id;
    let changed = admin.execute(
        "UPDATE atago.sync_inbox \
            SET processed_at = NULL, claimed_at = NULL, claimed_by = NULL \
          WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
            AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&t, &e],
    )?;
    assert_eq!(changed, 1, "exactly the one inbox row is reopened");
    Ok(())
}

/// SAD 7.3 item 5 through the loop (ADR-0090): a row whose event is already in the ledger is
/// finished as `AlreadyApplied` before `admit()`, without a reject log line. Before 6F-2b the
/// result was `REJECT/DEVICE_CHAIN_GAP` (ADR-0089 keputusan 3): #8 saw the head that this
/// very event had already moved.
#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn loop_replay_after_crash_is_already_applied_without_reject() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 64)?;
    let inbox = c1_inbox()?;
    insert_inbox_row(&mut admin, &inbox, DEFAULT_RECEIVED_US)?;

    let first = pass_once(&session, &RecordingLog::ok())?;
    assert!(matches!(
        first.events[0].result,
        EventResult::Done {
            completion: Completion::Applied,
            ..
        }
    ));
    let pair_before = ledger_hash_pair(&mut admin, &inbox)?;
    let head_before = device_head_hash(&mut admin, &inbox.tenant_id, &inbox.device_id)?;

    simulate_crash_before_mark(&mut admin, &inbox)?;
    let log = RecordingLog::ok();
    let second = pass_once(&session, &log)?;
    eprintln!(
        "6F-2 replay after crash: result={:?} rejects={:?}",
        second.events.first().map(|event| &event.result),
        log.calls()
    );

    assert_eq!(second.claimed, 1);
    assert!(
        log.calls().is_empty(),
        "an event already in the ledger must not be logged as a reject (ADR-0090)"
    );
    assert!(matches!(
        second.events[0].result,
        EventResult::Done {
            completion: Completion::AlreadyApplied,
            mark: MarkOutcome::Marked,
            ..
        }
    ));
    assert_eq!(ledger_hash_pair(&mut admin, &inbox)?, pair_before);
    assert_eq!(
        count_rows(&mut admin, "append_only_ledger", &inbox.tenant_id)?,
        1
    );
    let head_after = device_head_hash(&mut admin, &inbox.tenant_id, &inbox.device_id)?;
    assert_eq!(
        head_after, head_before,
        "a replay must not move the device head"
    );
    assert!(processed_at_is_set(&mut admin, &inbox)?);
    Ok(())
}

// ---------- 6F-3: scenario 16, two connections racing for one chain (ADR-0091) ----------

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

const GATE_TIMEOUT_SECS: u64 = 10;
const GATE_PARTIES: u32 = 2;
const RACE_TAG: u8 = 70;
const RACE_WORKER_ID: &str = "worker-6f3-a";

struct Gate {
    arrived: Mutex<u32>,
    changed: Condvar,
}

/// The first seal of each party waits until both parties have reached this point, which is
/// after the chain head was read and before `apply_admitted()`. Both therefore seal over the
/// same head and the unique index decides the winner. A wait that times out is an error, so
/// the test fails instead of passing without a real race. Later seals (retries) do not wait.
struct GatedSigner {
    inner: TestSigner,
    gate: Arc<Gate>,
    calls: Arc<AtomicU32>,
    waited: Cell<bool>,
}

impl GatedSigner {
    fn new(gate: &Arc<Gate>, calls: &Arc<AtomicU32>) -> Self {
        Self {
            inner: signer(),
            gate: Arc::clone(gate),
            calls: Arc::clone(calls),
            waited: Cell::new(false),
        }
    }

    fn wait_for_the_other_party(&self) -> Result<(), WorkerError> {
        let mut arrived = self
            .gate
            .arrived
            .lock()
            .map_err(|_| WorkerError::SealSignerUnavailable)?;
        *arrived += 1;
        self.gate.changed.notify_all();
        let (_guard, result) = self
            .gate
            .changed
            .wait_timeout_while(arrived, Duration::from_secs(GATE_TIMEOUT_SECS), |n| {
                *n < GATE_PARTIES
            })
            .map_err(|_| WorkerError::SealSignerUnavailable)?;
        if result.timed_out() {
            return Err(WorkerError::SealSignerUnavailable);
        }
        Ok(())
    }
}

impl SealSigner for GatedSigner {
    fn key_id(&self) -> &str {
        self.inner.key_id()
    }

    fn sign_seal(&self, preimage: &[u8]) -> Result<[u8; 64], WorkerError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if !self.waited.replace(true) {
            self.wait_for_the_other_party()?;
        }
        self.inner.sign_seal(preimage)
    }
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn two_threads_race_one_chain() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, RACE_TAG)?;
    let inbox = c1_inbox()?;
    insert_inbox_row(&mut admin, &inbox, DEFAULT_RECEIVED_US)?;
    let rows = c1_journal_rows(&inbox)?;
    let (rival_inbox, rival_rows) = make_rival(&inbox, &rows, 1)?;

    let gate = Arc::new(Gate {
        arrived: Mutex::new(0),
        changed: Condvar::new(),
    });
    let calls = Arc::new(AtomicU32::new(0));

    let loop_side = {
        let (gate, calls, session) = (Arc::clone(&gate), Arc::clone(&calls), session.clone());
        let mut client = connect_worker()?;
        std::thread::spawn(move || -> Result<String, String> {
            let gated = GatedSigner::new(&gate, &calls);
            let clock = clock_at(production_fixture::OCCURRED_AT_US);
            let log = RecordingLog::ok();
            let keys = fixture_owner_keys().map_err(|e| e.to_string())?;
            let registry = registry_sale().map_err(|e| e.to_string())?;
            let deps = BatchDeps {
                owner_keys: &keys,
                signer: &gated,
                registry: &registry,
                clock: &clock,
                log: &log,

                offline_policy: OfflinePolicy::default(),
                max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
                stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
                    max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
                },
            };
            let report = process_batch(&mut client, &session, RACE_WORKER_ID, &deps)
                .map_err(|e| format!("{e:?}"))?;
            Ok(format!("{:?}", report.events))
        })
    };
    let applier_side = {
        let (gate, calls, session) = (Arc::clone(&gate), Arc::clone(&calls), session.clone());
        let mut client = connect_worker()?;
        let (rival_inbox, rival_rows) = (rival_inbox.clone(), rival_rows);
        std::thread::spawn(move || -> Result<ApplyOutcome, String> {
            let gated = GatedSigner::new(&gate, &calls);
            let event = rival_event(&rival_inbox, &rival_rows);
            apply_event_with_retry(&mut client, &session, &event, &gated)
                .map_err(|e| format!("{e:?}"))
        })
    };
    let loop_report = loop_side.join().map_err(|_| "loop thread panicked")??;
    let applier_outcome = applier_side
        .join()
        .map_err(|_| "applier thread panicked")??;

    assert_eq!(applier_outcome, ApplyOutcome::Applied);
    assert!(
        loop_report.contains("Applied") && loop_report.contains("Marked"),
        "the loop must finish its row as applied and marked: {loop_report}"
    );
    assert!(!loop_report.contains("Stuck"), "{loop_report}");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        3,
        "two first seals that collided plus exactly one retry"
    );
    assert_eq!(
        count_rows(&mut admin, "append_only_ledger", &inbox.tenant_id)?,
        2
    );
    assert!(processed_at_is_set(&mut admin, &inbox)?);

    let ours = ledger_hash_pair(&mut admin, &inbox)?.ok_or("event under test missing")?;
    let theirs = ledger_hash_pair(&mut admin, &rival_inbox)?.ok_or("rival missing")?;
    let zero = vec![0_u8; 32];
    assert_ne!(
        ours.0, theirs.0,
        "two children of one parent would be a fork"
    );
    let (first, second, first_pair, second_pair) = if ours.0 == zero {
        (&inbox, &rival_inbox, &ours, &theirs)
    } else {
        (&rival_inbox, &inbox, &theirs, &ours)
    };
    assert_eq!(first_pair.0, zero, "exactly one genesis");
    let first_hash = ledger_event_hash(&Hash32::ZERO, first);
    assert_eq!(first_pair.1, first_hash.as_bytes().to_vec());
    assert_eq!(second_pair.0, first_hash.as_bytes().to_vec());
    let second_hash = ledger_event_hash(&first_hash, second);
    assert_eq!(second_pair.1, second_hash.as_bytes().to_vec());
    Ok(())
}

// ---------- 6F-2c: scenario 11, replay after a crash on PENDING_CAUSAL and QUARANTINE ----------

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn loop_replay_after_crash_on_pending_is_already_applied_without_reject() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 65)?;
    let inbox = r91_inbox()?;
    insert_inbox_row(&mut admin, &inbox, DEFAULT_RECEIVED_US)?;

    let first = pass_once(&session, &RecordingLog::ok())?;
    assert_eq!(first.claimed, 1);
    assert!(matches!(
        first.events[0].result,
        EventResult::Done {
            completion: Completion::PendingRecorded,
            mark: MarkOutcome::Marked,
            ..
        }
    ));
    assert_eq!(
        count_rows(&mut admin, "pending_causal_events", &inbox.tenant_id)?,
        1
    );
    assert_eq!(
        count_rows(&mut admin, "append_only_ledger", &inbox.tenant_id)?,
        0
    );
    let head_before = device_head_hash(&mut admin, &inbox.tenant_id, &inbox.device_id)?;
    assert_ne!(head_before, vec![0u8; 32]);

    simulate_crash_before_mark(&mut admin, &inbox)?;
    let log = RecordingLog::ok();
    let second = pass_once(&session, &log)?;
    eprintln!(
        "6F-2c pending replay after crash: result={:?} rejects={:?}",
        second.events.first().map(|event| &event.result),
        log.calls()
    );

    assert_eq!(second.claimed, 1);
    assert!(
        log.calls().is_empty(),
        "an event already parked in pending_causal_events must not be logged as a reject"
    );
    assert!(matches!(
        second.events[0].result,
        EventResult::Done {
            completion: Completion::AlreadyApplied,
            mark: MarkOutcome::Marked,
            ..
        }
    ));
    assert_eq!(
        count_rows(&mut admin, "pending_causal_events", &inbox.tenant_id)?,
        1
    );
    assert_eq!(
        count_rows(&mut admin, "append_only_ledger", &inbox.tenant_id)?,
        0
    );
    let head_after = device_head_hash(&mut admin, &inbox.tenant_id, &inbox.device_id)?;
    assert_eq!(head_after, head_before);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn loop_replay_after_crash_on_quarantine_is_already_applied_without_reject() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 66)?;
    let tenant = hex_array::<16>(production_fixture::TENANT_ID_HEX)?;
    let device = hex_array::<16>(production_fixture::DEVICE_ID_HEX)?;
    let t: &[u8] = &tenant;
    let d: &[u8] = &device;
    admin.execute(
        "UPDATE atago.tenant_devices SET status = 'REVOKED'          WHERE tenant_id = encode($1::bytea, 'hex')::uuid            AND device_id = encode($2::bytea, 'hex')::uuid",
        &[&t, &d],
    )?;

    let inbox = c1_inbox()?;
    insert_inbox_row(&mut admin, &inbox, DEFAULT_RECEIVED_US)?;

    let first = pass_once(&session, &RecordingLog::ok())?;
    assert_eq!(first.claimed, 1);
    assert!(matches!(
        first.events[0].result,
        EventResult::Done {
            completion: Completion::Quarantined,
            mark: MarkOutcome::Marked,
            ..
        }
    ));
    assert_eq!(count_rows(&mut admin, "quarantined_deltas", &tenant)?, 1);
    assert_eq!(count_rows(&mut admin, "append_only_ledger", &tenant)?, 0);
    let head_before = device_head_hash(&mut admin, &tenant, &device)?;
    assert_ne!(head_before, vec![0u8; 32]);

    simulate_crash_before_mark(&mut admin, &inbox)?;
    let log = RecordingLog::ok();
    let second = pass_once(&session, &log)?;
    eprintln!(
        "6F-2c quarantine replay after crash: result={:?} rejects={:?}",
        second.events.first().map(|event| &event.result),
        log.calls()
    );

    assert_eq!(second.claimed, 1);
    assert!(
        log.calls().is_empty(),
        "an event already stored in quarantined_deltas must not be logged as a reject"
    );
    assert!(matches!(
        second.events[0].result,
        EventResult::Done {
            completion: Completion::AlreadyApplied,
            mark: MarkOutcome::Marked,
            ..
        }
    ));
    assert_eq!(count_rows(&mut admin, "quarantined_deltas", &tenant)?, 1);
    assert_eq!(count_rows(&mut admin, "append_only_ledger", &tenant)?, 0);
    let head_after = device_head_hash(&mut admin, &tenant, &device)?;
    assert_eq!(head_after, head_before);

    admin.execute(
        "UPDATE atago.tenant_devices SET status = 'ACTIVE'          WHERE tenant_id = encode($1::bytea, 'hex')::uuid            AND device_id = encode($2::bytea, 'hex')::uuid",
        &[&t, &d],
    )?;
    Ok(())
}

// ---------- 6F-4 / Scenario 16 full: two worker loops racing for one chain ----------

use atago_admit::process_batch::BatchReport;
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, ED25519_SEED_LEN, HASH_LEN, KEY_ACCOUNT_CODE, KEY_ACTOR_ID,
    KEY_AMOUNT_MINOR, KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, MIN_SCHEMA_VERSION,
    MLDSA65_PUBKEY_LEN, MLDSA65_RND_LEN, MLDSA65_SEED_LEN, UUID_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::ActorId;
use atago_core::payload::encode_validated_payload;
use atago_core::ports::EntropyPort;
use atago_core::signer::{DeviceMldsaSignerPort, SoftwareMldsa65DeviceSigner};
use std::thread::JoinHandle;
use zeroize::Zeroizing;

const SECOND_RACE_TAG: u8 = 71;
const SECOND_WORKER_ID: &str = "worker-6f4-b";
const SECOND_SALE_AMOUNT_MINOR: u64 = 1500;
const RACE_ROUNDS: u8 = 6;
const KIND_SECOND_DEVICE: u8 = 0xD2;
const KIND_SECOND_EVENT: u8 = 0xEC;
const KIND_SECOND_ENTRY: u8 = 0xEF;
const KIND_SECOND_SESSION: u8 = 0x5F;
const EVENT_TYPE_SALE: &str = "sale";
const ACCOUNT_DEBIT: &str = "ACC_A";
const ACCOUNT_CREDIT: &str = "ACC_B";

// Deterministic test-only seeds (NOT-SECRET, never used outside tests; byte arrays keep 64-hex clean).
const SECOND_DEVICE_ED25519_SEED: [u8; ED25519_SEED_LEN] = [0xD2; ED25519_SEED_LEN];
const SECOND_DEVICE_MLDSA_SEED: [u8; MLDSA65_SEED_LEN] = [0xD3; MLDSA65_SEED_LEN];
const SECOND_DEVICE_MLDSA_RND: [u8; MLDSA65_RND_LEN] = [0xD4; MLDSA65_RND_LEN];
// RFC 8032 section 7.1 test vector 2 secret key (NOT-SECRET; matches production_fixture::ACTOR_PUB_HEX).
const RFC8032_TEST2_SEED: [u8; ED25519_SEED_LEN] = [
    0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e, 0x0f,
    0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8, 0xa6, 0xfb,
];

struct FixedEntropy([u8; MLDSA65_RND_LEN]);

impl EntropyPort for FixedEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        if out.len() != self.0.len() {
            return Err(DomainError::EntropyUnavailable);
        }
        out.copy_from_slice(&self.0);
        Ok(())
    }
}

fn wait_until_arrived(gate: &Gate, target: u32) -> TestResult {
    let arrived = gate.arrived.lock().map_err(|_| "gate mutex poisoned")?;
    let (_guard, timeout) = gate
        .changed
        .wait_timeout_while(arrived, Duration::from_secs(GATE_TIMEOUT_SECS), |n| {
            *n < target
        })
        .map_err(|_| "gate condvar failed")?;
    if timeout.timed_out() {
        return Err(format!("timed out waiting for gate arrival >= {target}").into());
    }
    Ok(())
}

fn seed_second_device(
    admin: &mut Client,
    tenant: &[u8; UUID_LEN],
    device_id: &[u8; UUID_LEN],
    mldsa_pub: &[u8; MLDSA65_PUBKEY_LEN],
    round: u8,
) -> Result<WorkerSession, Box<dyn std::error::Error>> {
    let dev_pub = SigningKey::from_bytes(&SECOND_DEVICE_ED25519_SEED)
        .verifying_key()
        .to_bytes();
    let actor = hex_array::<UUID_LEN>(production_fixture::ACTOR_ID_HEX)?;
    let session_id = unique_id(KIND_SECOND_SESSION, tenant[15], round, 2);
    let (tb, db, dp, mb) = (
        tenant.as_slice(),
        device_id.as_slice(),
        dev_pub.as_slice(),
        mldsa_pub.as_slice(),
    );
    let (sb, ab) = (session_id.as_slice(), actor.as_slice());

    admin.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, \
         status, lease_expires_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, \
                 'ACTIVE', now() + interval '1 day') \
         ON CONFLICT (tenant_id, device_id) DO UPDATE SET \
             ed25519_pub = EXCLUDED.ed25519_pub, \
             mldsa65_pub = EXCLUDED.mldsa65_pub, \
             status = EXCLUDED.status, \
             device_head_hash = EXCLUDED.device_head_hash",
        &[&tb, &db, &dp, &mb],
    )?;
    admin.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, \
         expires_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                 encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'WORKER', \
                 now() + interval '1 hour') \
         ON CONFLICT (session_id) DO NOTHING",
        &[&sb, &tb, &db, &ab],
    )?;
    Ok(WorkerSession {
        session_id,
        tenant_id: *tenant,
    })
}

fn build_second_device_payload(
    actor_id: &ActorId,
    round: u8,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let entry_debit = unique_id(KIND_SECOND_ENTRY, SECOND_RACE_TAG, round, 1);
    let entry_credit = unique_id(KIND_SECOND_ENTRY, SECOND_RACE_TAG, round, 2);
    let entries = CborValue::MapList(vec![
        vec![
            (KEY_ENTRY_ID, CborValue::Bytes(&entry_debit)),
            (KEY_ACCOUNT_CODE, CborValue::Text(ACCOUNT_DEBIT)),
            (KEY_DIRECTION, CborValue::Text(DIRECTION_DEBIT)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(SECOND_SALE_AMOUNT_MINOR)),
        ],
        vec![
            (KEY_ENTRY_ID, CborValue::Bytes(&entry_credit)),
            (KEY_ACCOUNT_CODE, CborValue::Text(ACCOUNT_CREDIT)),
            (KEY_DIRECTION, CborValue::Text(DIRECTION_CREDIT)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(SECOND_SALE_AMOUNT_MINOR)),
        ],
    ]);
    let body = CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
        (KEY_ENTRIES, entries),
    ]);
    let body_cbor = encode(&body)?;
    Ok(encode_validated_payload(
        MIN_SCHEMA_VERSION,
        EVENT_TYPE_SALE,
        &body_cbor,
        actor_id,
    )?)
}

fn build_second_device_inbox(
    tenant: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    round: u8,
) -> Result<(InboxRow, [u8; MLDSA65_PUBKEY_LEN]), Box<dyn std::error::Error>> {
    let actor_bytes = hex_array::<UUID_LEN>(production_fixture::ACTOR_ID_HEX)?;
    let actor_id = ActorId::from_bytes(actor_bytes);
    let event_id = unique_id(KIND_SECOND_EVENT, SECOND_RACE_TAG, round, 2);
    let payload = build_second_device_payload(&actor_id, round)?;
    let occurred_at_us = production_fixture::OCCURRED_AT_US;
    let preimage = device_preimage(
        &DeviceId::from_bytes(device_id),
        &EventId::from_bytes(event_id),
        &Hash32::ZERO,
        occurred_at_us,
        &payload,
    );

    let dev_key = SigningKey::from_bytes(&SECOND_DEVICE_ED25519_SEED);
    let actor_key = SigningKey::from_bytes(&RFC8032_TEST2_SEED);
    if actor_key.verifying_key().to_bytes() != hex_array::<32>(production_fixture::ACTOR_PUB_HEX)? {
        return Err("RFC8032 test 2 seed does not match ACTOR_PUB_HEX".into());
    }
    let mldsa_signer = SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes(device_id),
        Zeroizing::new(SECOND_DEVICE_MLDSA_SEED),
    )?;
    let mut entropy = FixedEntropy(SECOND_DEVICE_MLDSA_RND);
    let sig_mldsa = mldsa_signer.sign_device_preimage_mldsa65(&preimage, &mut entropy)?;
    let mldsa_pub = mldsa_signer.public_key_bytes();

    let inbox = InboxRow {
        tenant_id: tenant,
        event_id,
        device_id,
        prev_hash: [0u8; HASH_LEN],
        occurred_at_us,
        payload,
        sig_ed25519: dev_key.sign(&preimage).to_bytes(),
        sig_mldsa65: sig_mldsa.to_vec(),
        sig_actor_ed25519: actor_key.sign(&preimage).to_bytes(),
        approver_actor_id: None,
        sig_approver_ed25519: None,
    };
    Ok((inbox, mldsa_pub))
}

fn spawn_worker_loop(
    gate: &Arc<Gate>,
    calls: &Arc<AtomicU32>,
    session: &WorkerSession,
    worker_id: &'static str,
) -> Result<JoinHandle<Result<BatchReport, String>>, Box<dyn std::error::Error>> {
    let (gate, calls, session) = (Arc::clone(gate), Arc::clone(calls), session.clone());
    let mut client = connect_worker()?;
    Ok(std::thread::spawn(move || {
        let gated = GatedSigner::new(&gate, &calls);
        let clock = clock_at(production_fixture::OCCURRED_AT_US);
        let log = RecordingLog::ok();
        let keys = fixture_owner_keys().map_err(|e| e.to_string())?;
        let registry = registry_sale().map_err(|e| e.to_string())?;
        let deps = BatchDeps {
            owner_keys: &keys,
            signer: &gated,
            registry: &registry,
            clock: &clock,
            log: &log,
            offline_policy: OfflinePolicy::default(),
            max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
            stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
                max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
            },
        };
        process_batch(&mut client, &session, worker_id, &deps).map_err(|e| format!("{e:?}"))
    }))
}

fn assert_worker_applied_one(
    label: &str,
    report: &BatchReport,
    expected_event_id: &[u8; UUID_LEN],
) -> TestResult {
    assert_eq!(report.claimed, 1, "{label}: expected 1 claimed row");
    assert_eq!(report.events.len(), 1, "{label}: expected 1 event report");
    let event = report
        .events
        .first()
        .ok_or_else(|| format!("{label}: missing event report"))?;
    assert_eq!(
        &event.event_id, expected_event_id,
        "{label}: event_id mismatch"
    );
    match &event.result {
        EventResult::Done {
            completion: Completion::Applied,
            mark: MarkOutcome::Marked,
            ..
        } => Ok(()),
        other => Err(format!("{label}: expected Applied + Marked, got {other:?}").into()),
    }
}

fn assert_linear_two_event_chain(
    admin: &mut Client,
    inbox1: &InboxRow,
    inbox2: &InboxRow,
) -> TestResult {
    assert_eq!(
        count_rows(admin, "append_only_ledger", &inbox1.tenant_id)?,
        2
    );
    assert!(processed_at_is_set(admin, inbox1)?);
    assert!(processed_at_is_set(admin, inbox2)?);

    let pair1 = ledger_hash_pair(admin, inbox1)?.ok_or("event 1 missing from ledger")?;
    let pair2 = ledger_hash_pair(admin, inbox2)?.ok_or("event 2 missing from ledger")?;
    let zero = vec![0_u8; HASH_LEN];
    assert_ne!(
        pair1.0, pair2.0,
        "two children of one parent would be a fork"
    );

    let (first, second, first_pair, second_pair) = if pair1.0 == zero {
        (inbox1, inbox2, &pair1, &pair2)
    } else {
        (inbox2, inbox1, &pair2, &pair1)
    };
    assert_eq!(first_pair.0, zero, "exactly one genesis");
    let first_hash = ledger_event_hash(&Hash32::ZERO, first);
    assert_eq!(first_pair.1, first_hash.as_bytes().to_vec());
    assert_eq!(second_pair.0, first_hash.as_bytes().to_vec());
    let second_hash = ledger_event_hash(&first_hash, second);
    assert_eq!(second_pair.1, second_hash.as_bytes().to_vec());

    let head1 = device_head_hash(admin, &inbox1.tenant_id, &inbox1.device_id)?;
    assert_eq!(head1, expected_device_head(inbox1)?.as_bytes().to_vec());
    let head2 = device_head_hash(admin, &inbox2.tenant_id, &inbox2.device_id)?;
    assert_eq!(head2, expected_device_head(inbox2)?.as_bytes().to_vec());
    Ok(())
}

fn run_two_worker_loops_round(round: u8) -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session1 = seed_fixture_tenant(&mut admin, SECOND_RACE_TAG + round)?;
    let inbox1 = c1_inbox()?;
    let device2_id = unique_id(KIND_SECOND_DEVICE, SECOND_RACE_TAG, 0, 2);
    let (inbox2, mldsa_pub2) = build_second_device_inbox(inbox1.tenant_id, device2_id, round)?;
    let session2 = seed_second_device(
        &mut admin,
        &inbox1.tenant_id,
        &device2_id,
        &mldsa_pub2,
        round,
    )?;

    let gate = Arc::new(Gate {
        arrived: Mutex::new(0),
        changed: Condvar::new(),
    });
    let calls = Arc::new(AtomicU32::new(0));

    // Stage inbox insertion so Worker A cannot claim both rows in one claim_batch pass.
    insert_inbox_row(&mut admin, &inbox1, DEFAULT_RECEIVED_US)?;
    let worker_a = spawn_worker_loop(&gate, &calls, &session1, RACE_WORKER_ID)?;
    wait_until_arrived(&gate, 1)?;

    insert_inbox_row(&mut admin, &inbox2, DEFAULT_RECEIVED_US + 1)?;
    let worker_b = spawn_worker_loop(&gate, &calls, &session2, SECOND_WORKER_ID)?;

    let report_a = worker_a.join().map_err(|_| "worker A panicked")??;
    let report_b = worker_b.join().map_err(|_| "worker B panicked")??;

    assert_worker_applied_one("worker A", &report_a, &inbox1.event_id)?;
    assert_worker_applied_one("worker B", &report_b, &inbox2.event_id)?;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        3,
        "round {round}: two colliding initial seals plus exactly one retry"
    );
    assert_linear_two_event_chain(&mut admin, &inbox1, &inbox2)
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn two_worker_loops_race_one_chain() -> TestResult {
    for round in 0..RACE_ROUNDS {
        run_two_worker_loops_round(round)?;
    }
    Ok(())
}

// ---------- 6F-5: the production clock and reject log through the loop (ADR-0095) ----------

const REAL_PORTS_TAG: u8 = 80;

/// Independent of `format_reject_line`: the expected log line is built here, not by the code
/// under test.
fn lowercase_hex(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn micros_now() -> Result<i64, Box<dyn std::error::Error>> {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    Ok(i64::try_from(since.as_micros())?)
}

fn processed_at_micros(
    admin: &mut Client,
    inbox: &InboxRow,
) -> Result<i64, Box<dyn std::error::Error>> {
    let t: &[u8] = &inbox.tenant_id;
    let e: &[u8] = &inbox.event_id;
    let row = admin.query_one(
        "SELECT (extract(epoch FROM processed_at) * 1000000)::bigint FROM atago.sync_inbox \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
           AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&t, &e],
    )?;
    Ok(row.try_get(0)?)
}

struct RealPass {
    admin: Client,
    inbox: InboxRow,
    report: atago_admit::process_batch::BatchReport,
    head_before: Vec<u8>,
    clock_before: i64,
    clock_after: i64,
}

/// One pass over the recorded Production genesis event with the real `SystemClock` and the
/// caller's log. The fixture is dated 2026-11-01, so a real clock after that date rejects it
/// with `CLOCK_DRIFT` (SAD 5 #9).
fn pass_with_real_clock(
    tag: u8,
    log: &dyn RejectLog,
) -> Result<RealPass, Box<dyn std::error::Error>> {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, tag)?;
    let inbox = c1_inbox()?;
    insert_inbox_row(&mut admin, &inbox, DEFAULT_RECEIVED_US)?;
    let head_before = device_head_hash(&mut admin, &inbox.tenant_id, &inbox.device_id)?;
    let keys = fixture_owner_keys()?;
    let registry = registry_sale()?;
    let clock = atago_admit::batch_ports::SystemClock;
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &signer(),
        registry: &registry,
        clock: &clock,
        log,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let mut worker = connect_worker()?;
    let clock_before = micros_now()?;
    let report = process_batch(&mut worker, &session, WORKER_ID, &deps)?;
    let clock_after = micros_now()?;
    Ok(RealPass {
        admin,
        inbox,
        report,
        head_before,
        clock_before,
        clock_after,
    })
}

fn pass_with_real_clock_future_reject(
    log: &dyn RejectLog,
) -> Result<RealPass, Box<dyn std::error::Error>> {
    let mut admin = connect_superuser()?;
    truncate_shared_state(&mut admin)?;
    let now_us = micros_now()?;
    let future_us = now_us + MAX_CLOCK_DRIFT_US + 60_000_000;
    let fresh = prepare_fresh_fixture(future_us)?;
    let session = install_fresh_fixture(&mut admin, &fresh)?;
    insert_inbox_row(&mut admin, &fresh.inbox, now_us)?;
    let head_before = device_head_hash(&mut admin, &fresh.tenant_id, &fresh.device_id)?;
    let keys = FixedOwnerKeys(fresh.owner_pub);
    let registry = registry_sale()?;
    let clock = atago_admit::batch_ports::SystemClock;
    let seal = signer();
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &seal,
        registry: &registry,
        clock: &clock,
        log,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let mut worker = connect_worker()?;
    let clock_before = micros_now()?;
    let report = process_batch(&mut worker, &session, WORKER_ID, &deps)?;
    let clock_after = micros_now()?;
    Ok(RealPass {
        admin,
        inbox: fresh.inbox,
        report,
        head_before,
        clock_before,
        clock_after,
    })
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn real_clock_quarantines_a_stale_fixture_event() -> TestResult {
    let log =
        atago_admit::reject_log::WriterRejectLog::new(std::io::BufWriter::new(Vec::<u8>::new()));
    let mut run = pass_with_real_clock(REAL_PORTS_TAG, &log)?;

    assert_eq!(run.report.claimed, 1);
    match &run.report.events[0].result {
        EventResult::Done {
            completion: Completion::Quarantined,
            mark: MarkOutcome::Marked,
            ..
        } => {}
        other => return Err(format!("unexpected: {other:?}").into()),
    }
    let sink = log.into_inner().map_err(|e| format!("{e:?}"))?;
    assert!(
        sink.get_ref().is_empty(),
        "quarantine never writes a reject line"
    );
    assert!(processed_at_is_set(&mut run.admin, &run.inbox)?);
    assert_eq!(
        count_rows(&mut run.admin, "append_only_ledger", &run.inbox.tenant_id)?,
        0
    );
    let tid: &[u8] = &run.inbox.tenant_id;
    let eid: &[u8] = &run.inbox.event_id;
    let reason: String = run.admin.query_one(
        "SELECT quarantine_reason FROM atago.quarantined_deltas          WHERE tenant_id = encode($1::bytea, 'hex')::uuid            AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&tid, &eid],
    )?.get(0);
    assert_eq!(reason, "OFFLINE_WINDOW_EXCEEDED");
    let head_after = device_head_hash(&mut run.admin, &run.inbox.tenant_id, &run.inbox.device_id)?;
    assert_ne!(
        run.head_before, head_after,
        "quarantined event still advances device head"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn real_clock_and_writer_log_reject_a_future_event() -> TestResult {
    let log =
        atago_admit::reject_log::WriterRejectLog::new(std::io::BufWriter::new(Vec::<u8>::new()));
    let mut run = pass_with_real_clock_future_reject(&log)?;

    assert_eq!(run.report.claimed, 1);
    match &run.report.events[0].result {
        EventResult::Done {
            completion: Completion::Rejected(RejectCode::ClockDrift),
            mark: MarkOutcome::Marked,
            ..
        } => {}
        other => return Err(format!("unexpected: {other:?}").into()),
    }
    let sink = log.into_inner().map_err(|e| format!("{e:?}"))?;
    assert!(
        sink.buffer().is_empty(),
        "the line must have been flushed before the row was marked"
    );
    let expected = format!(
        "REJECT tenant_id={} event_id={} code=CLOCK_DRIFT\n",
        lowercase_hex(&run.inbox.tenant_id),
        lowercase_hex(&run.inbox.event_id)
    );
    assert_eq!(String::from_utf8(sink.get_ref().clone())?, expected);
    assert!(processed_at_is_set(&mut run.admin, &run.inbox)?);
    assert_eq!(
        count_rows(&mut run.admin, "append_only_ledger", &run.inbox.tenant_id)?,
        0,
        "a rejected event writes no ledger row"
    );
    let head_after = device_head_hash(&mut run.admin, &run.inbox.tenant_id, &run.inbox.device_id)?;
    assert_eq!(run.head_before, head_after, "the device head must not move");
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn real_clock_stamps_processed_at_inside_the_pass_window() -> TestResult {
    let log = RecordingLog::ok();
    let mut run = pass_with_real_clock_future_reject(&log)?;

    match &run.report.events[0].result {
        EventResult::Done {
            completion: Completion::Rejected(RejectCode::ClockDrift),
            mark: MarkOutcome::Marked,
            ..
        } => {}
        other => return Err(format!("unexpected: {other:?}").into()),
    }
    let processed = processed_at_micros(&mut run.admin, &run.inbox)?;
    assert!(
        run.clock_before <= processed && processed <= run.clock_after,
        "processed_at {processed} must lie in [{}, {}]: a clock that returns zero, seconds, \
         or milliseconds would also reject with CLOCK_DRIFT but fails here",
        run.clock_before,
        run.clock_after
    );
    Ok(())
}

struct AlwaysFailingSink;

impl std::io::Write for AlwaysFailingSink {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("sink write failed"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn a_failing_writer_leaves_the_row_unmarked() -> TestResult {
    let log = atago_admit::reject_log::WriterRejectLog::new(AlwaysFailingSink);
    let mut run = pass_with_real_clock_future_reject(&log)?;

    match &run.report.events[0].result {
        EventResult::Stuck(StuckReason::LogFailed(WorkerError::RejectLogFailed)) => {}
        other => return Err(format!("unexpected: {other:?}").into()),
    }
    assert!(
        !processed_at_is_set(&mut run.admin, &run.inbox)?,
        "a code that never reached the sink must not let the row be marked (ADR-0085 D1)"
    );
    assert_eq!(
        count_rows(&mut run.admin, "append_only_ledger", &run.inbox.tenant_id)?,
        0
    );
    Ok(())
}

// ==================== 6F-6 (ADR-0096) ====================
// Fresh self-contained Production fixture signed at runtime with SystemClock. Covers the
// success path through process_batch end-to-end without the recorded 2026-11-01 fixture.
// Cert not_before/not_after, occurred_at_us, and the sale event signature are all anchored
// to the real clock at test start, so the test stays valid on any future wall-clock date.

const FRESH_FIXTURE_TAG: u8 = 0x90;
const FRESH_OWNER_SEED: [u8; 32] = [0xA0; 32];
const FRESH_DEVICE_ED25519_SEED: [u8; 32] = [0xA1; 32];
const FRESH_DEVICE_MLDSA_SEED: [u8; 32] = [0xA2; 32];
const FRESH_DEVICE_MLDSA_RND: [u8; MLDSA65_RND_LEN] = [0xA3; MLDSA65_RND_LEN];
const FRESH_ACTOR_ED25519_SEED: [u8; 32] = [0xA4; 32];
const FRESH_CERT_VALIDITY_US: i64 = 3_600_000_000;
const FRESH_SALE_AMOUNT_MINOR: u64 = 2_500;
const FRESH_TENANT_NAME: &str = "6F-6 fresh fixture tenant";
const KIND_FRESH_TENANT: u8 = 0x54;
const KIND_FRESH_DEVICE: u8 = 0xD4;
const KIND_FRESH_ACTOR: u8 = 0xA4;
const KIND_FRESH_CERT: u8 = 0xC6;
const KIND_FRESH_SESSION: u8 = 0x5F;
const KIND_FRESH_EVENT: u8 = 0xE4;
const KIND_FRESH_ENTRY: u8 = 0xEE;
const ATAGO_CAP_CERT_PREFIX: &[u8] = b"ATAGO_CAP_CERT_V1:";

struct FreshFixture {
    tenant_id: [u8; 16],
    device_id: [u8; 16],
    actor_id: [u8; 16],
    cert_id: [u8; 16],
    session_id: [u8; 16],
    owner_pub: [u8; 32],
    device_ed25519_pub: [u8; 32],
    device_mldsa_pub: [u8; MLDSA65_PUBKEY_LEN],
    actor_ed25519_pub: [u8; 32],
    cert_cbor: Vec<u8>,
    cert_sig: [u8; 64],
    inbox: InboxRow,
}

fn truncate_shared_state(admin: &mut Client) -> TestResult {
    admin.batch_execute(
        "TRUNCATE atago.append_only_ledger, atago.ledger_entries, \
         atago.pending_causal_events, atago.quarantined_deltas, \
         atago.quarantine_resolutions, atago.tenant_chain_heads, atago.sync_inbox, atago.capability_certs CASCADE",
    )?;
    admin.batch_execute(
        "UPDATE atago.tenant_devices SET device_head_hash = atago.zero_hash32(), last_accepted_occurred_at = NULL",
    )?;
    Ok(())
}

fn fresh_cert_payload(
    tenant_id: &[u8; 16],
    actor_id: &[u8; 16],
    occurred_at_us: i64,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let not_before = u64::try_from(occurred_at_us - FRESH_CERT_VALIDITY_US)?;
    let not_after = u64::try_from(occurred_at_us + FRESH_CERT_VALIDITY_US)?;
    let actions = CborValue::TextList(vec!["sale"]);
    let cert = CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("tenant_id", CborValue::Bytes(tenant_id)),
        ("actor_id", CborValue::Bytes(actor_id)),
        ("actions", actions),
        ("not_before", CborValue::Uint(not_before)),
        ("not_after", CborValue::Uint(not_after)),
    ]);
    Ok(encode(&cert)?)
}

fn fresh_sale_payload(
    actor_id: &[u8; 16],
    entry_debit: &[u8; 16],
    entry_credit: &[u8; 16],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let entries = CborValue::MapList(vec![
        vec![
            (KEY_ENTRY_ID, CborValue::Bytes(entry_debit)),
            (KEY_ACCOUNT_CODE, CborValue::Text(ACCOUNT_DEBIT)),
            (KEY_DIRECTION, CborValue::Text(DIRECTION_DEBIT)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(FRESH_SALE_AMOUNT_MINOR)),
        ],
        vec![
            (KEY_ENTRY_ID, CborValue::Bytes(entry_credit)),
            (KEY_ACCOUNT_CODE, CborValue::Text(ACCOUNT_CREDIT)),
            (KEY_DIRECTION, CborValue::Text(DIRECTION_CREDIT)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(FRESH_SALE_AMOUNT_MINOR)),
        ],
    ]);
    let actor = ActorId::from_bytes(*actor_id);
    let body = CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id)),
        (KEY_ENTRIES, entries),
    ]);
    let body_cbor = encode(&body)?;
    Ok(encode_validated_payload(
        MIN_SCHEMA_VERSION,
        EVENT_TYPE_SALE,
        &body_cbor,
        &actor,
    )?)
}

fn prepare_fresh_fixture(now_us: i64) -> Result<FreshFixture, Box<dyn std::error::Error>> {
    let tenant_id = unique_id(KIND_FRESH_TENANT, FRESH_FIXTURE_TAG, 0, 0);
    let device_id = unique_id(KIND_FRESH_DEVICE, FRESH_FIXTURE_TAG, 0, 0);
    let actor_id = unique_id(KIND_FRESH_ACTOR, FRESH_FIXTURE_TAG, 0, 0);
    let cert_id = unique_id(KIND_FRESH_CERT, FRESH_FIXTURE_TAG, 0, 0);
    let session_id = unique_id(KIND_FRESH_SESSION, FRESH_FIXTURE_TAG, 0, 0);
    let event_id = unique_id(KIND_FRESH_EVENT, FRESH_FIXTURE_TAG, 0, 0);
    let entry_debit = unique_id(KIND_FRESH_ENTRY, FRESH_FIXTURE_TAG, 0, 1);
    let entry_credit = unique_id(KIND_FRESH_ENTRY, FRESH_FIXTURE_TAG, 0, 2);

    let owner_key = SigningKey::from_bytes(&FRESH_OWNER_SEED);
    let owner_pub = owner_key.verifying_key().to_bytes();
    let dev_ed_key = SigningKey::from_bytes(&FRESH_DEVICE_ED25519_SEED);
    let device_ed25519_pub = dev_ed_key.verifying_key().to_bytes();
    let actor_ed_key = SigningKey::from_bytes(&FRESH_ACTOR_ED25519_SEED);
    let actor_ed25519_pub = actor_ed_key.verifying_key().to_bytes();

    let mldsa_signer = SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes(device_id),
        Zeroizing::new(FRESH_DEVICE_MLDSA_SEED),
    )?;
    let device_mldsa_pub = mldsa_signer.public_key_bytes();

    let cert_cbor = fresh_cert_payload(&tenant_id, &actor_id, now_us)?;
    let mut cap_input = Vec::with_capacity(ATAGO_CAP_CERT_PREFIX.len() + cert_cbor.len());
    cap_input.extend_from_slice(ATAGO_CAP_CERT_PREFIX);
    cap_input.extend_from_slice(&cert_cbor);
    let cert_sig = owner_key.sign(&cap_input).to_bytes();

    let payload = fresh_sale_payload(&actor_id, &entry_debit, &entry_credit)?;
    let preimage = device_preimage(
        &DeviceId::from_bytes(device_id),
        &EventId::from_bytes(event_id),
        &Hash32::ZERO,
        now_us,
        &payload,
    );
    let sig_ed25519 = dev_ed_key.sign(&preimage).to_bytes();
    let sig_actor = actor_ed_key.sign(&preimage).to_bytes();
    let mut entropy = FixedEntropy(FRESH_DEVICE_MLDSA_RND);
    let sig_mldsa = mldsa_signer.sign_device_preimage_mldsa65(&preimage, &mut entropy)?;

    let inbox = InboxRow {
        tenant_id,
        event_id,
        device_id,
        prev_hash: [0u8; 32],
        occurred_at_us: now_us,
        payload,
        sig_ed25519,
        sig_mldsa65: sig_mldsa.to_vec(),
        sig_actor_ed25519: sig_actor,
        approver_actor_id: None,
        sig_approver_ed25519: None,
    };

    Ok(FreshFixture {
        tenant_id,
        device_id,
        actor_id,
        cert_id,
        session_id,
        owner_pub,
        device_ed25519_pub,
        device_mldsa_pub,
        actor_ed25519_pub,
        cert_cbor,
        cert_sig,
        inbox,
    })
}

fn install_fresh_fixture(
    admin: &mut Client,
    fresh: &FreshFixture,
) -> Result<WorkerSession, Box<dyn std::error::Error>> {
    let t: &[u8] = &fresh.tenant_id;
    let d: &[u8] = &fresh.device_id;
    let a: &[u8] = &fresh.actor_id;
    let c: &[u8] = &fresh.cert_id;
    let s: &[u8] = &fresh.session_id;
    let dp: &[u8] = &fresh.device_ed25519_pub;
    let mb: &[u8] = &fresh.device_mldsa_pub;
    let ap: &[u8] = &fresh.actor_ed25519_pub;
    let cc: &[u8] = &fresh.cert_cbor;
    let cs: &[u8] = &fresh.cert_sig;

    admin.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES \
         (encode($1::bytea, 'hex')::uuid, $2) ON CONFLICT (tenant_id) DO NOTHING",
        &[&t, &FRESH_TENANT_NAME],
    )?;

    let seal_pub = SigningKey::from_bytes(&SEAL_SEED)
        .verifying_key()
        .to_bytes();
    let spb: &[u8] = &seal_pub;
    admin.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub) VALUES ($1, $2) \
         ON CONFLICT (key_id) DO NOTHING",
        &[&SEAL_KEY_ID, &spb],
    )?;

    admin.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, \
         status, lease_expires_at) VALUES \
         (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, \
          'ACTIVE', now() + interval '1 day') \
         ON CONFLICT (tenant_id, device_id) DO UPDATE SET \
             ed25519_pub = EXCLUDED.ed25519_pub, \
             mldsa65_pub = EXCLUDED.mldsa65_pub, \
             status = EXCLUDED.status, \
             device_head_hash = EXCLUDED.device_head_hash",
        &[&t, &d, &dp, &mb],
    )?;

    admin.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) VALUES \
         (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE') \
         ON CONFLICT (tenant_id, actor_id) DO UPDATE SET ed25519_pub = EXCLUDED.ed25519_pub",
        &[&t, &a, &ap],
    )?;

    admin.execute(
        "INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, \
         cert_cbor, owner_sig_ed25519, issued_at) VALUES \
         (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
          encode($3::bytea, 'hex')::uuid, $4, $5, now())",
        &[&t, &c, &a, &cc, &cs],
    )?;

    admin.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, \
         role_name, expires_at) VALUES \
         (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
          encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'WORKER', \
          now() + interval '1 hour') ON CONFLICT (session_id) DO NOTHING",
        &[&s, &t, &d, &a],
    )?;

    Ok(WorkerSession {
        session_id: fresh.session_id,
        tenant_id: fresh.tenant_id,
    })
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn fresh_fixture_success_path_with_real_clock() -> TestResult {
    let mut admin = connect_superuser()?;
    truncate_shared_state(&mut admin)?;

    let clock_before = micros_now()?;
    let fresh = prepare_fresh_fixture(clock_before)?;
    let session = install_fresh_fixture(&mut admin, &fresh)?;
    insert_inbox_row(&mut admin, &fresh.inbox, clock_before)?;
    let head_before = device_head_hash(&mut admin, &fresh.tenant_id, &fresh.device_id)?;

    let keys = FixedOwnerKeys(fresh.owner_pub);
    let registry = registry_sale()?;
    let clock = atago_admit::batch_ports::SystemClock;
    let log = RecordingLog::ok();
    let seal = signer();
    let deps = BatchDeps {
        owner_keys: &keys,
        signer: &seal,
        registry: &registry,
        clock: &clock,
        log: &log,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let mut worker = connect_worker()?;
    let report = process_batch(&mut worker, &session, WORKER_ID, &deps)?;
    let clock_after = micros_now()?;

    assert_eq!(report.claimed, 1);
    assert_eq!(report.events.len(), 1);
    match &report.events[0].result {
        EventResult::Done {
            completion: Completion::Applied,
            mark: MarkOutcome::Marked,
            ..
        } => {}
        other => return Err(format!("expected Applied+Marked, got {other:?}").into()),
    }
    assert!(
        log.calls().is_empty(),
        "a successful pass must not log a reject code"
    );
    assert!(processed_at_is_set(&mut admin, &fresh.inbox)?);
    assert_eq!(
        count_rows(&mut admin, "append_only_ledger", &fresh.tenant_id)?,
        1,
        "a successful pass writes exactly one ledger row"
    );
    let head_after = device_head_hash(&mut admin, &fresh.tenant_id, &fresh.device_id)?;
    let expected = expected_device_head(&fresh.inbox)?.as_bytes().to_vec();
    assert_eq!(head_after, expected, "device head follows next_device_head");
    assert_ne!(head_before, head_after, "a successful pass moves the head");

    // occurred_at_us and processed_at must both come from the real clock and stay within
    // the +-15 minute normal drift window, proving the pass runs on SystemClock.
    assert!(fresh.inbox.occurred_at_us <= clock_after);
    assert!(
        fresh.inbox.occurred_at_us + MAX_CLOCK_DRIFT_US >= clock_before,
        "the pass must run within the +-15 minute drift window"
    );
    let processed = processed_at_micros(&mut admin, &fresh.inbox)?;
    assert!(
        clock_before <= processed && processed <= clock_after,
        "processed_at {processed} must lie inside [{clock_before}, {clock_after}]"
    );
    Ok(())
}
