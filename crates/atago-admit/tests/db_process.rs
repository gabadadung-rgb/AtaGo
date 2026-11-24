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
use atago_core::decision::{Decision, RejectCode};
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
    };
    let mut worker = connect_worker()?;
    let _ = process_batch(&mut worker, &session, WORKER_ID, &deps)?;

    let disposition = plan_disposition(Decision::AdmitLedger, &inbox)?;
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

    let disposition = plan_disposition(Decision::PendingCausal, &inbox)?;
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

    let disposition = plan_disposition(Decision::PendingCausal, &inbox)?;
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
    let disposition = plan_disposition(Decision::Quarantine, &inbox)?;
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
