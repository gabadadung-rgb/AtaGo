//! Database tests for pending-causal reprocessing (ADR-0078, SAD 7.4): rule K1 (device head),
//! reject-on-reprocess is `Stuck`, quarantine paths, `DUPLICATE_REVERSAL`, and the NULL device
//! head rule of migration 0011. Run through scripts/test_db_worker.sh with `--test-threads=1`
//! (`reset_fixture_tenant` truncates shared tables).
//!
//! Limit: only one signed reversal exists in the fixture, so a cascade of pendings (a pending
//! that releases another pending) is not exercised here.

mod production_fixture;

use atago_admit::apply::{AdmittedEvent, QuarantineReason};
use atago_admit::batch_ports::{RejectLog, ServerClock};
use atago_admit::constants::{MAX_REPROCESS_DEPTH, SWEEP_LIMIT, SWEEP_RETRY_AFTER_MICROS};
use atago_admit::error::WorkerError;
use atago_admit::inbox::InboxRow;
use atago_admit::outcome::ApplyOutcome;
use atago_admit::owner_keys::TrustedOwnerKeys;
use atago_admit::pending_reprocess::reprocess_pendings_for;
use atago_admit::pending_sweep::sweep_orphan_pendings;
use atago_admit::process::apply_event_with_retry;
use atago_admit::process_batch::{process_batch, BatchDeps};
use atago_admit::process_event::{Completion, EventResult, PendingResult, StuckReason};
use atago_admit::session::WorkerSession;
use atago_admit::signer::SealSigner;
use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::decision::{Decision, RejectCode};
use atago_core::device_head::next_device_head;
use atago_core::ids::{DeviceId, EventId, Hash32};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::preimage::device_preimage;
use atago_core::type_registry::{StepUpPolicy, TypeRegistry};
use ed25519_dalek::{Signer, SigningKey};
use postgres::{Client, NoTls};
use std::cell::{Cell, RefCell};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SEAL_KEY_ID: &str = "test-seal-6d3";
const SEAL_SEED: [u8; 32] = [7u8; 32];
const WORKER_ID: &str = "worker-6e";
const RECEIVED_US: i64 = 1_700_000_000_000_000;
const SIXTEEN_MINUTES_AND_ONE_US: i64 = 16 * 60 * 1_000_000 + 1;

// ---------- helpers (same shape as db_process.rs) ----------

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

/// A row that only the database sees (never goes through `admit()`): seeds the ledger.
fn synthetic_inbox(event_id: [u8; 16]) -> Result<InboxRow, Box<dyn std::error::Error>> {
    Ok(InboxRow {
        tenant_id: hex_array(production_fixture::TENANT_ID_HEX)?,
        event_id,
        device_id: hex_array(production_fixture::DEVICE_ID_HEX)?,
        prev_hash: [0xA5u8; 32],
        occurred_at_us: production_fixture::OCCURRED_AT_US,
        payload: vec![0xA1, 0x01, 0x02],
        sig_ed25519: [0u8; 64],
        sig_mldsa65: vec![0u8; 3309],
        sig_actor_ed25519: [0u8; 64],
        approver_actor_id: None,
        sig_approver_ed25519: None,
    })
}

fn journal_rows(tag: u8) -> Result<Vec<JournalRow>, Box<dyn std::error::Error>> {
    let tenant = hex_array::<16>(production_fixture::TENANT_ID_HEX)?;
    Ok(vec![
        JournalRow {
            entry_id: unique_id(0xEE, tenant[15], tag, 1),
            account_code: "ACC_A".to_owned(),
            side: JournalSide::Debit,
            amount_minor: 100,
        },
        JournalRow {
            entry_id: unique_id(0xEE, tenant[15], tag, 2),
            account_code: "ACC_B".to_owned(),
            side: JournalSide::Credit,
            amount_minor: 100,
        },
    ])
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
         VALUES (encode($1::bytea, 'hex')::uuid, '6E fixture tenant') \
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

struct FixedClock(Cell<i64>);

impl ServerClock for FixedClock {
    fn now_micros(&self) -> Result<i64, atago_admit::error::WorkerError> {
        Ok(self.0.get())
    }
}

/// One recorded reject: code, tenant id, event id.
type RejectCall = (RejectCode, [u8; 16], [u8; 16]);

struct RecordingLog {
    calls: RefCell<Vec<RejectCall>>,
}

impl RejectLog for RecordingLog {
    fn record_reject(
        &self,
        tenant_id: &[u8; 16],
        event_id: &[u8; 16],
        code: RejectCode,
    ) -> Result<(), WorkerError> {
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

struct Harness {
    keys: FixedOwnerKeys,
    registry: TypeRegistry,
    signer: TestSigner,
    clock: FixedClock,
    log: RecordingLog,
}

impl Harness {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let mut registry = TypeRegistry::new();
        registry.register_with_policy("sale", &[1], StepUpPolicy::NotRequired)?;
        Ok(Self {
            keys: FixedOwnerKeys(hex_array(production_fixture::OWNER_PUB_HEX)?),
            registry,
            signer: TestSigner {
                key: SigningKey::from_bytes(&SEAL_SEED),
            },
            clock: FixedClock(Cell::new(production_fixture::OCCURRED_AT_US)),
            log: RecordingLog {
                calls: RefCell::new(Vec::new()),
            },
        })
    }

    fn deps(&self) -> BatchDeps<'_> {
        BatchDeps {
            owner_keys: &self.keys,
            signer: &self.signer,
            registry: &self.registry,
            clock: &self.clock,
            log: &self.log,
            offline_policy: OfflinePolicy::default(),
            max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
            stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
                max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
            },
        }
    }

    fn reject_log_len(&self) -> usize {
        self.log.calls.borrow().len()
    }
}

// ---------- scenario helpers ----------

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

fn device_head_hash(admin: &mut Client) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let tenant = hex_array::<16>(production_fixture::TENANT_ID_HEX)?;
    let device = hex_array::<16>(production_fixture::DEVICE_ID_HEX)?;
    let t: &[u8] = &tenant;
    let d: &[u8] = &device;
    let row = admin.query_one(
        "SELECT device_head_hash FROM atago.tenant_devices \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
           AND device_id = encode($2::bytea, 'hex')::uuid",
        &[&t, &d],
    )?;
    Ok(row.try_get(0)?)
}

fn count_rows(admin: &mut Client, table: &str) -> Result<i64, Box<dyn std::error::Error>> {
    let tenant = hex_array::<16>(production_fixture::TENANT_ID_HEX)?;
    let t: &[u8] = &tenant;
    let sql = format!(
        "SELECT count(*) FROM atago.{table} WHERE tenant_id = encode($1::bytea, 'hex')::uuid"
    );
    Ok(admin.query_one(sql.as_str(), &[&t])?.try_get(0)?)
}

fn quarantine_reason(admin: &mut Client) -> Result<String, Box<dyn std::error::Error>> {
    let tenant = hex_array::<16>(production_fixture::TENANT_ID_HEX)?;
    let t: &[u8] = &tenant;
    let row = admin.query_one(
        "SELECT quarantine_reason FROM atago.quarantined_deltas \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid LIMIT 1",
        &[&t],
    )?;
    Ok(row.try_get(0)?)
}

fn set_device_status(admin: &mut Client, status: &str) -> TestResult {
    let tenant = hex_array::<16>(production_fixture::TENANT_ID_HEX)?;
    let device = hex_array::<16>(production_fixture::DEVICE_ID_HEX)?;
    let t: &[u8] = &tenant;
    let d: &[u8] = &device;
    admin.execute(
        "UPDATE atago.tenant_devices SET status = $3 \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
           AND device_id = encode($2::bytea, 'hex')::uuid",
        &[&t, &d, &status],
    )?;
    Ok(())
}

fn set_device_head(admin: &mut Client, head: &[u8]) -> TestResult {
    let tenant = hex_array::<16>(production_fixture::TENANT_ID_HEX)?;
    let device = hex_array::<16>(production_fixture::DEVICE_ID_HEX)?;
    let t: &[u8] = &tenant;
    let d: &[u8] = &device;
    admin.execute(
        "UPDATE atago.tenant_devices SET device_head_hash = $3 \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
           AND device_id = encode($2::bytea, 'hex')::uuid",
        &[&t, &d, &head],
    )?;
    Ok(())
}

/// Parks R91 as PENDING_CAUSAL through the real batch loop (its parent does not exist yet).
fn park_r91(
    admin: &mut Client,
    worker: &mut Client,
    session: &WorkerSession,
    h: &Harness,
) -> Result<InboxRow, Box<dyn std::error::Error>> {
    let inbox = r91_inbox()?;
    insert_inbox_row(admin, &inbox, RECEIVED_US)?;
    let report = process_batch(worker, session, WORKER_ID, &h.deps())?;
    match report.events.first().map(|e| &e.result) {
        Some(EventResult::Done {
            completion: Completion::PendingRecorded,
            ..
        }) => {}
        other => return Err(format!("R91 was not parked: {other:?}").into()),
    }
    assert_eq!(count_rows(admin, "pending_causal_events")?, 1);
    let parked_us = h.clock.0.get();
    let tid: &[u8] = &inbox.tenant_id;
    let eid: &[u8] = &inbox.event_id;
    admin.execute(
        "UPDATE atago.pending_causal_events          SET parked_at = (TIMESTAMPTZ 'epoch' + ($3::bigint * INTERVAL '1 microsecond'))          WHERE tenant_id = encode($1::bytea, 'hex')::uuid            AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&tid, &eid, &parked_us],
    )?;
    Ok(inbox)
}

/// Puts a ledger event straight into the ledger. The device head given is the current one, so
/// the head does not move (a NULL head is only valid for a parked event, migration 0011).
fn seed_ledger_event(
    admin: &mut Client,
    worker: &mut Client,
    session: &WorkerSession,
    h: &Harness,
    event_id: [u8; 16],
    reversal_of: Option<[u8; 16]>,
    tag: u8,
) -> TestResult {
    let inbox = synthetic_inbox(event_id)?;
    let rows = journal_rows(tag)?;
    let current = device_head_hash(admin)?;
    let head = Hash32::try_from_slice(&current).map_err(|_| "device head is not 32 bytes")?;
    let event = AdmittedEvent {
        journal_policy: atago_core::type_registry::JournalPolicy::Required,
        decision: Decision::AdmitLedger,
        inbox: &inbox,
        new_device_head: Some(head),
        reversal_of: reversal_of.map(EventId::from_bytes),
        quarantine_reason: None,
        rows: &rows,
    };
    let outcome = apply_event_with_retry(worker, session, &event, &h.signer)
        .map_err(|e| format!("seeding the ledger failed: {e:?}"))?;
    assert_eq!(outcome, ApplyOutcome::Applied);
    Ok(())
}

fn parent_id() -> Result<[u8; 16], Box<dyn std::error::Error>> {
    hex_array(production_fixture::R91_PARENT_ID_HEX)
}

// ---------- tests ----------

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn parent_arrival_applies_the_pending_although_the_stored_head_moved_past_it() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 21)?;
    let h = Harness::new()?;
    let mut worker = connect_worker()?;
    let r91 = park_r91(&mut admin, &mut worker, &session, &h)?;
    let parked_head = device_head_hash(&mut admin)?;
    assert_ne!(
        parked_head,
        r91.prev_hash.to_vec(),
        "precondition: the stored head moved past the event (ADR-0083)"
    );

    seed_ledger_event(&mut admin, &mut worker, &session, &h, parent_id()?, None, 1)?;
    let reports = reprocess_pendings_for(&mut worker, &session, &h.deps(), &parent_id()?, 0)?;

    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].result, PendingResult::Applied);
    assert_eq!(reports[0].cascade_error, None);
    assert_eq!(count_rows(&mut admin, "append_only_ledger")?, 2);
    assert_eq!(count_rows(&mut admin, "pending_causal_events")?, 0);
    assert_eq!(
        device_head_hash(&mut admin)?,
        expected_device_head(&r91)?.as_bytes().to_vec(),
        "reprocessing must leave the head where parking put it"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn reprocessing_never_writes_the_device_head() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 22)?;
    let h = Harness::new()?;
    let mut worker = connect_worker()?;
    let _r91 = park_r91(&mut admin, &mut worker, &session, &h)?;
    seed_ledger_event(&mut admin, &mut worker, &session, &h, parent_id()?, None, 2)?;

    let sentinel = [0xABu8; 32];
    set_device_head(&mut admin, &sentinel)?;
    let reports = reprocess_pendings_for(&mut worker, &session, &h.deps(), &parent_id()?, 0)?;

    assert_eq!(reports[0].result, PendingResult::Applied);
    assert_eq!(
        device_head_hash(&mut admin)?,
        sentinel.to_vec(),
        "a NULL head must not move or reset the stored head (ADR-0078 item 4)"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn a_reject_on_reprocess_is_stuck_and_keeps_the_pending() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 23)?;
    let h = Harness::new()?;
    let mut worker = connect_worker()?;
    let _r91 = park_r91(&mut admin, &mut worker, &session, &h)?;
    seed_ledger_event(&mut admin, &mut worker, &session, &h, parent_id()?, None, 3)?;
    let head_before = device_head_hash(&mut admin)?;

    h.clock
        .0
        .set(production_fixture::OCCURRED_AT_US - SIXTEEN_MINUTES_AND_ONE_US);
    let reports = reprocess_pendings_for(&mut worker, &session, &h.deps(), &parent_id()?, 0)?;

    assert_eq!(reports.len(), 1);
    assert_eq!(
        reports[0].result,
        PendingResult::Stuck(StuckReason::ReprocessRejected(RejectCode::ClockDrift))
    );
    assert_eq!(
        h.reject_log_len(),
        0,
        "a stuck pending is not a final reject"
    );
    assert_eq!(count_rows(&mut admin, "pending_causal_events")?, 1);
    assert_eq!(
        count_rows(&mut admin, "append_only_ledger")?,
        1,
        "only the parent"
    );
    assert_eq!(device_head_hash(&mut admin)?, head_before);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn a_revoked_device_sends_the_pending_to_quarantine_and_clears_it() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 24)?;
    let h = Harness::new()?;
    let mut worker = connect_worker()?;
    let _r91 = park_r91(&mut admin, &mut worker, &session, &h)?;
    seed_ledger_event(&mut admin, &mut worker, &session, &h, parent_id()?, None, 4)?;
    set_device_status(&mut admin, "REVOKED")?;
    let head_before = device_head_hash(&mut admin)?;

    let reports = reprocess_pendings_for(&mut worker, &session, &h.deps(), &parent_id()?, 0)?;

    assert_eq!(reports[0].result, PendingResult::Quarantined);
    assert_eq!(count_rows(&mut admin, "quarantined_deltas")?, 1);
    assert_eq!(count_rows(&mut admin, "pending_causal_events")?, 0);
    assert_eq!(
        count_rows(&mut admin, "append_only_ledger")?,
        1,
        "only the parent"
    );
    assert_eq!(quarantine_reason(&mut admin)?, "REVOKED_OR_STALE_DEVICE");
    assert_eq!(device_head_hash(&mut admin)?, head_before);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn a_second_reversal_of_one_parent_is_quarantined_as_duplicate_reversal() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 25)?;
    let h = Harness::new()?;
    let mut worker = connect_worker()?;
    let _r91 = park_r91(&mut admin, &mut worker, &session, &h)?;
    seed_ledger_event(&mut admin, &mut worker, &session, &h, parent_id()?, None, 5)?;
    let first_reversal = unique_id(0xEB, 0xB1, 0xC1, 0);
    seed_ledger_event(
        &mut admin,
        &mut worker,
        &session,
        &h,
        first_reversal,
        Some(parent_id()?),
        6,
    )?;
    let head_before = device_head_hash(&mut admin)?;

    let reports = reprocess_pendings_for(&mut worker, &session, &h.deps(), &parent_id()?, 0)?;

    assert_eq!(reports[0].result, PendingResult::Quarantined);
    assert_eq!(quarantine_reason(&mut admin)?, "DUPLICATE_REVERSAL");
    assert_eq!(count_rows(&mut admin, "pending_causal_events")?, 0);
    assert_eq!(
        count_rows(&mut admin, "append_only_ledger")?,
        2,
        "the journal must not be reversed twice"
    );
    assert_eq!(count_rows(&mut admin, "ledger_entries")?, 4);
    assert_eq!(device_head_hash(&mut admin)?, head_before);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn a_pending_without_its_inbox_row_is_stuck_and_stays() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 26)?;
    let h = Harness::new()?;
    let mut worker = connect_worker()?;
    let r91 = park_r91(&mut admin, &mut worker, &session, &h)?;
    seed_ledger_event(&mut admin, &mut worker, &session, &h, parent_id()?, None, 7)?;
    let e: &[u8] = &r91.event_id;
    admin.execute(
        "DELETE FROM atago.sync_inbox WHERE event_id = encode($1::bytea, 'hex')::uuid",
        &[&e],
    )?;

    let reports = reprocess_pendings_for(&mut worker, &session, &h.deps(), &parent_id()?, 0)?;

    assert_eq!(
        reports[0].result,
        PendingResult::Stuck(StuckReason::Lookup(WorkerError::InvalidDatabaseValue))
    );
    assert_eq!(count_rows(&mut admin, "pending_causal_events")?, 1);
    assert_eq!(count_rows(&mut admin, "append_only_ledger")?, 1);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn reprocess_at_the_depth_bound_is_refused_before_touching_anything() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 27)?;
    let h = Harness::new()?;
    let mut worker = connect_worker()?;
    let refused = reprocess_pendings_for(
        &mut worker,
        &session,
        &h.deps(),
        &parent_id()?,
        MAX_REPROCESS_DEPTH,
    );
    assert_eq!(refused, Err(WorkerError::ReprocessDepthExceeded));
    let last_allowed = reprocess_pendings_for(
        &mut worker,
        &session,
        &h.deps(),
        &parent_id()?,
        MAX_REPROCESS_DEPTH - 1,
    )?;
    assert!(
        last_allowed.is_empty(),
        "no pending exists, so nothing to report"
    );
    Ok(())
}

// ---------- migration 0011: NULL device head (decision D3 = A) ----------

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn a_new_pending_with_a_null_head_is_refused() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 28)?;
    let h = Harness::new()?;
    let mut worker = connect_worker()?;
    let inbox = r91_inbox()?;
    let rows: Vec<JournalRow> = Vec::new();
    let event = AdmittedEvent {
        journal_policy: atago_core::type_registry::JournalPolicy::Required,
        decision: Decision::PendingCausal,
        inbox: &inbox,
        new_device_head: None,
        reversal_of: Some(EventId::from_bytes(parent_id()?)),
        quarantine_reason: None,
        rows: &rows,
    };
    let result = apply_event_with_retry(&mut worker, &session, &event, &h.signer);
    assert!(
        result.is_err(),
        "a new PENDING_CAUSAL must move the head: {result:?}"
    );
    assert_eq!(count_rows(&mut admin, "pending_causal_events")?, 0);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn a_ledger_event_with_a_null_head_and_no_pending_row_is_refused() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 29)?;
    let h = Harness::new()?;
    let mut worker = connect_worker()?;
    let inbox = synthetic_inbox(unique_id(0xEB, 0xB1, 0xD1, 0))?;
    let rows = journal_rows(8)?;
    let event = AdmittedEvent {
        journal_policy: atago_core::type_registry::JournalPolicy::Required,
        decision: Decision::AdmitLedger,
        inbox: &inbox,
        new_device_head: None,
        reversal_of: None,
        quarantine_reason: None,
        rows: &rows,
    };
    let result = apply_event_with_retry(&mut worker, &session, &event, &h.signer);
    assert!(
        result.is_err(),
        "NULL head without a pending row: {result:?}"
    );
    assert_eq!(count_rows(&mut admin, "append_only_ledger")?, 0);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn a_quarantine_with_a_null_head_and_no_pending_row_is_refused() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 30)?;
    let h = Harness::new()?;
    let mut worker = connect_worker()?;
    let inbox = synthetic_inbox(unique_id(0xEB, 0xB1, 0xD2, 0))?;
    let rows: Vec<JournalRow> = Vec::new();
    let event = AdmittedEvent {
        journal_policy: atago_core::type_registry::JournalPolicy::Required,
        decision: Decision::Quarantine,
        inbox: &inbox,
        new_device_head: None,
        reversal_of: None,
        quarantine_reason: Some(QuarantineReason::RevokedOrStaleDevice),
        rows: &rows,
    };
    let result = apply_event_with_retry(&mut worker, &session, &event, &h.signer);
    assert!(
        result.is_err(),
        "NULL head without a pending row: {result:?}"
    );
    assert_eq!(count_rows(&mut admin, "quarantined_deltas")?, 0);
    Ok(())
}

// ---------- orphan sweep (ADR-0087) ----------

/// `last_attempt_at_us` of every pending of the fixture tenant, oldest parked first.
fn attempt_marks(admin: &mut Client) -> Result<Vec<Option<i64>>, Box<dyn std::error::Error>> {
    let tenant = hex_array::<16>(production_fixture::TENANT_ID_HEX)?;
    let t: &[u8] = &tenant;
    let rows = admin.query(
        "SELECT last_attempt_at_us FROM atago.pending_causal_events \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid ORDER BY parked_at, event_id",
        &[&t],
    )?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        out.push(row.try_get(0)?);
    }
    Ok(out)
}

/// Inserts a pending whose inbox row does not exist, parked `n` seconds from now, waiting on
/// the fixture parent. A sweep can only leave it `Stuck(Lookup)`: enough to test scheduling.
fn insert_fake_pending(admin: &mut Client, n: usize) -> TestResult {
    let tenant = hex_array::<16>(production_fixture::TENANT_ID_HEX)?;
    let device = hex_array::<16>(production_fixture::DEVICE_ID_HEX)?;
    let parent = parent_id()?;
    let mut event = [0x77u8; 16];
    event[15] = u8::try_from(n)?;
    let offset = i32::try_from(n)?;
    let (t, d, e, p): (&[u8], &[u8], &[u8], &[u8]) = (&tenant, &device, &event, &parent);
    let payload: &[u8] = &[1u8];
    let seal_sig: &[u8] = &[0u8; 64];
    admin.execute(
        "INSERT INTO atago.pending_causal_events \
            (tenant_id, event_id, device_id, reversal_of, occurred_at_us, payload, \
             seal_key_id, seal_sig, parked_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                 encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, \
                 $5, $6, $7, $8, now() + ($9::int * interval '1 second'))",
        &[
            &t,
            &e,
            &d,
            &p,
            &RECEIVED_US,
            &payload,
            &SEAL_KEY_ID,
            &seal_sig,
            &offset,
        ],
    )?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn the_sweep_applies_an_orphan_whose_parent_is_already_in_the_ledger() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 41)?;
    let h = Harness::new()?;
    let mut worker = connect_worker()?;
    let r91 = park_r91(&mut admin, &mut worker, &session, &h)?;
    seed_ledger_event(&mut admin, &mut worker, &session, &h, parent_id()?, None, 3)?;

    let swept = sweep_orphan_pendings(&mut worker, &session, &h.deps())?;

    assert_eq!(swept.sweep_error, None);
    assert_eq!(swept.reports.len(), 1);
    assert_eq!(swept.reports[0].result, PendingResult::Applied);
    assert_eq!(swept.reports[0].mark_error, None);
    assert_eq!(count_rows(&mut admin, "append_only_ledger")?, 2);
    assert_eq!(count_rows(&mut admin, "pending_causal_events")?, 0);
    assert_eq!(
        device_head_hash(&mut admin)?,
        expected_device_head(&r91)?.as_bytes().to_vec(),
        "the sweep must leave the head where parking put it (rule K1)"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn the_sweep_ignores_a_pending_whose_parent_is_not_in_the_ledger() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 42)?;
    let h = Harness::new()?;
    let mut worker = connect_worker()?;
    park_r91(&mut admin, &mut worker, &session, &h)?;

    let swept = sweep_orphan_pendings(&mut worker, &session, &h.deps())?;

    assert!(swept.reports.is_empty());
    assert_eq!(swept.sweep_error, None);
    assert_eq!(count_rows(&mut admin, "pending_causal_events")?, 1);
    assert_eq!(attempt_marks(&mut admin)?, vec![None]);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn a_sweep_with_nothing_to_do_reports_nothing() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 43)?;
    let h = Harness::new()?;
    let mut worker = connect_worker()?;

    let swept = sweep_orphan_pendings(&mut worker, &session, &h.deps())?;

    assert!(swept.reports.is_empty());
    assert_eq!(swept.sweep_error, None);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn a_stuck_orphan_is_marked_and_then_left_alone_until_the_cooldown_passes() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 44)?;
    let h = Harness::new()?;
    let mut worker = connect_worker()?;
    park_r91(&mut admin, &mut worker, &session, &h)?;
    seed_ledger_event(&mut admin, &mut worker, &session, &h, parent_id()?, None, 4)?;

    let t0 =
        production_fixture::OCCURRED_AT_US - SIXTEEN_MINUTES_AND_ONE_US - SWEEP_RETRY_AFTER_MICROS;
    h.clock.0.set(t0);
    let first = sweep_orphan_pendings(&mut worker, &session, &h.deps())?;
    assert_eq!(first.reports.len(), 1);
    assert_eq!(
        first.reports[0].result,
        PendingResult::Stuck(StuckReason::ReprocessRejected(RejectCode::ClockDrift))
    );
    assert_eq!(first.reports[0].mark_error, None);
    assert_eq!(attempt_marks(&mut admin)?, vec![Some(t0)]);

    h.clock.0.set(t0 + SWEEP_RETRY_AFTER_MICROS - 1);
    let early = sweep_orphan_pendings(&mut worker, &session, &h.deps())?;
    assert!(
        early.reports.is_empty(),
        "inside the cooldown nothing is swept"
    );
    assert_eq!(attempt_marks(&mut admin)?, vec![Some(t0)]);

    let t1 = t0 + SWEEP_RETRY_AFTER_MICROS;
    h.clock.0.set(t1);
    let due = sweep_orphan_pendings(&mut worker, &session, &h.deps())?;
    assert_eq!(
        due.reports.len(),
        1,
        "exactly one cooldown later it is swept again"
    );
    assert_eq!(attempt_marks(&mut admin)?, vec![Some(t1)]);
    assert_eq!(count_rows(&mut admin, "pending_causal_events")?, 1);
    assert_eq!(
        h.reject_log_len(),
        0,
        "a stuck reprocess never reaches the reject log"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn the_sweep_is_bounded_and_a_never_tried_pending_goes_before_retried_ones() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 45)?;
    let h = Harness::new()?;
    let mut worker = connect_worker()?;
    seed_ledger_event(&mut admin, &mut worker, &session, &h, parent_id()?, None, 5)?;
    for n in 0..=SWEEP_LIMIT {
        insert_fake_pending(&mut admin, n)?;
    }

    let t0 = production_fixture::OCCURRED_AT_US;
    let first = sweep_orphan_pendings(&mut worker, &session, &h.deps())?;
    assert_eq!(
        first.reports.len(),
        SWEEP_LIMIT,
        "one pass examines at most SWEEP_LIMIT"
    );
    let marks = attempt_marks(&mut admin)?;
    assert_eq!(marks.len(), SWEEP_LIMIT + 1);
    assert_eq!(
        marks.last(),
        Some(&None),
        "the newest pending was left for the next pass"
    );
    assert!(marks.iter().take(SWEEP_LIMIT).all(|m| *m == Some(t0)));

    let t1 = t0 + SWEEP_RETRY_AFTER_MICROS;
    h.clock.0.set(t1);
    sweep_orphan_pendings(&mut worker, &session, &h.deps())?;
    let after = attempt_marks(&mut admin)?;
    assert_eq!(
        after.last(),
        Some(&Some(t1)),
        "the never-tried pending must not starve behind retried ones"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn one_pass_sweeps_an_orphan_before_claiming() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 46)?;
    let h = Harness::new()?;
    let mut worker = connect_worker()?;
    park_r91(&mut admin, &mut worker, &session, &h)?;
    seed_ledger_event(&mut admin, &mut worker, &session, &h, parent_id()?, None, 6)?;

    let report = process_batch(&mut worker, &session, WORKER_ID, &h.deps())?;

    assert_eq!(
        report.claimed, 0,
        "no new inbox row exists, so nothing is claimed"
    );
    assert!(report.events.is_empty());
    assert_eq!(report.sweep.sweep_error, None);
    assert_eq!(
        report.sweep.reports.len(),
        1,
        "the orphan is swept inside the same pass"
    );
    assert_eq!(report.sweep.reports[0].result, PendingResult::Applied);
    assert_eq!(count_rows(&mut admin, "pending_causal_events")?, 0);
    assert_eq!(count_rows(&mut admin, "append_only_ledger")?, 2);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn the_sweep_ignores_an_orphan_when_only_some_other_event_is_in_the_ledger() -> TestResult {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, 47)?;
    let h = Harness::new()?;
    let mut worker = connect_worker()?;
    park_r91(&mut admin, &mut worker, &session, &h)?;
    let other_event = [0x55u8; 16];
    assert_ne!(
        other_event,
        parent_id()?,
        "the ledger event must not be the awaited parent"
    );
    seed_ledger_event(&mut admin, &mut worker, &session, &h, other_event, None, 7)?;

    let swept = sweep_orphan_pendings(&mut worker, &session, &h.deps())?;

    assert!(
        swept.reports.is_empty(),
        "a ledger that holds some other event does not release a pending waiting for its parent"
    );
    assert_eq!(swept.sweep_error, None);
    assert_eq!(count_rows(&mut admin, "pending_causal_events")?, 1);
    assert_eq!(attempt_marks(&mut admin)?, vec![None]);
    Ok(())
}

/// A clock that fails on exactly one read (counted from 1) and answers `now` on every other.
/// Failing on one read only matters: a swallowed error at that read cannot hide behind a
/// later failure (ADR-0088).
struct FlakyClock {
    now: i64,
    fail_at: Option<usize>,
    reads: Cell<usize>,
}

impl ServerClock for FlakyClock {
    fn now_micros(&self) -> Result<i64, WorkerError> {
        let read = self.reads.get() + 1;
        self.reads.set(read);
        if self.fail_at == Some(read) {
            return Err(WorkerError::ClockUnavailable);
        }
        Ok(self.now)
    }
}

type ClockSetup = fn(
    &mut Client,
    &mut Client,
    &WorkerSession,
    &Harness,
) -> Result<i64, Box<dyn std::error::Error>>;

type ClockCheck = fn(&mut Client, &atago_admit::process_batch::BatchReport) -> TestResult;

struct PassRun {
    outcome: Result<atago_admit::process_batch::BatchReport, WorkerError>,
    reads: usize,
    admin: Client,
}

fn run_pass_with_clock(
    tag: u8,
    setup: ClockSetup,
    fail_at: Option<usize>,
) -> Result<PassRun, Box<dyn std::error::Error>> {
    let mut admin = connect_superuser()?;
    reset_fixture_tenant(&mut admin)?;
    let session = seed_fixture_tenant(&mut admin, tag)?;
    let h = Harness::new()?;
    let mut worker = connect_worker()?;
    let now = setup(&mut admin, &mut worker, &session, &h)?;
    let clock = FlakyClock {
        now,
        fail_at,
        reads: Cell::new(0),
    };
    let deps = BatchDeps {
        owner_keys: &h.keys,
        signer: &h.signer,
        registry: &h.registry,
        clock: &clock,
        log: &h.log,
        offline_policy: OfflinePolicy::default(),
        max_pending_per_tenant: atago_admit::constants::DEFAULT_MAX_PENDING_PER_TENANT,
        stuck_alarm: atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: atago_admit::constants::DEFAULT_STUCK_ALARM_MAX_AGE_SECS,
        },
    };
    let outcome = process_batch(&mut worker, &session, WORKER_ID, &deps);
    Ok(PassRun {
        outcome,
        reads: clock.reads.get(),
        admin,
    })
}

/// Runs the scenario once with a healthy clock, then once per clock read with exactly that
/// read failing. Every one of those passes must stop with `ClockUnavailable`.
fn every_clock_read_is_batch_fatal(
    tag: u8,
    min_reads: usize,
    setup: ClockSetup,
    check: ClockCheck,
) -> TestResult {
    let mut base = run_pass_with_clock(tag, setup, None)?;
    let report = base
        .outcome
        .map_err(|error| format!("the baseline pass failed: {error:?}"))?;
    check(&mut base.admin, &report)?;
    let reads = base.reads;
    assert!(
        reads >= min_reads,
        "the scenario must reach every clock reader: {reads} reads, expected at least {min_reads}"
    );
    for k in 1..=reads {
        let run = run_pass_with_clock(tag, setup, Some(k))?;
        match run.outcome {
            Err(WorkerError::ClockUnavailable) => {}
            other => {
                return Err(format!(
                    "a failing clock read {k} of {reads} must stop the pass, got {other:?}"
                )
                .into())
            }
        }
    }
    Ok(())
}

fn setup_applicable_orphan(
    admin: &mut Client,
    worker: &mut Client,
    session: &WorkerSession,
    h: &Harness,
) -> Result<i64, Box<dyn std::error::Error>> {
    park_r91(admin, worker, session, h)?;
    seed_ledger_event(admin, worker, session, h, parent_id()?, None, 8)?;
    Ok(h.clock.0.get())
}

fn setup_stuck_orphan(
    admin: &mut Client,
    worker: &mut Client,
    session: &WorkerSession,
    h: &Harness,
) -> Result<i64, Box<dyn std::error::Error>> {
    park_r91(admin, worker, session, h)?;
    seed_ledger_event(admin, worker, session, h, parent_id()?, None, 9)?;
    Ok(production_fixture::OCCURRED_AT_US - SIXTEEN_MINUTES_AND_ONE_US)
}

fn setup_new_inbox_row(
    admin: &mut Client,
    _worker: &mut Client,
    _session: &WorkerSession,
    h: &Harness,
) -> Result<i64, Box<dyn std::error::Error>> {
    insert_inbox_row(admin, &r91_inbox()?, RECEIVED_US)?;
    Ok(h.clock.0.get())
}

fn check_orphan_applied(
    _admin: &mut Client,
    report: &atago_admit::process_batch::BatchReport,
) -> TestResult {
    assert_eq!(report.sweep.reports.len(), 1);
    assert_eq!(report.sweep.reports[0].result, PendingResult::Applied);
    Ok(())
}

fn check_orphan_marked(
    admin: &mut Client,
    report: &atago_admit::process_batch::BatchReport,
) -> TestResult {
    assert_eq!(report.sweep.reports.len(), 1);
    assert_eq!(report.sweep.reports[0].mark_error, None);
    let at = production_fixture::OCCURRED_AT_US - SIXTEEN_MINUTES_AND_ONE_US;
    assert_eq!(attempt_marks(admin)?, vec![Some(at)]);
    Ok(())
}

fn check_new_row_parked(
    _admin: &mut Client,
    report: &atago_admit::process_batch::BatchReport,
) -> TestResult {
    assert_eq!(report.claimed, 1);
    assert!(matches!(
        report.events.first().map(|event| &event.result),
        Some(EventResult::Done {
            completion: Completion::PendingRecorded,
            ..
        })
    ));
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn every_clock_read_is_batch_fatal_when_an_orphan_is_applied() -> TestResult {
    every_clock_read_is_batch_fatal(48, 3, setup_applicable_orphan, check_orphan_applied)
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn every_clock_read_is_batch_fatal_when_an_orphan_stays_stuck() -> TestResult {
    every_clock_read_is_batch_fatal(49, 4, setup_stuck_orphan, check_orphan_marked)
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn every_clock_read_is_batch_fatal_when_a_new_inbox_row_is_processed() -> TestResult {
    every_clock_read_is_batch_fatal(50, 4, setup_new_inbox_row, check_new_row_parked)
}
