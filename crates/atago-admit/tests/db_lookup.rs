//! Database tests for the readers of Step 6D-1 (ADR-0082).
//!
//! Run through scripts/test_db_worker.sh. All tests are ignored during ordinary `cargo test`
//! because they need an isolated temporary PostgreSQL cluster with the `atago_ed25519`
//! extension. The seal key is a TEST key from a fixed seed: not a secret, never for production.
//!
//! Proves that each reader runs as the `atago_admit` role under RLS, finds exactly what the SAD
//! says it must find, and writes nothing. Helpers are copied from `db_apply.rs` on purpose:
//! there is no shared test module yet.

use atago_admit::apply::{AdmittedEvent, QuarantineReason};
use atago_admit::error::WorkerError;
use atago_admit::inbox::InboxRow;
use atago_admit::lookup_actor::read_actor;
use atago_admit::lookup_cert::{read_all_certs, read_latest_cert};
use atago_admit::lookup_device::read_device;
use atago_admit::lookup_event::{read_event_already_recorded, read_event_in_ledger};
use atago_admit::lookup_parent::read_parent_evidence;
use atago_admit::outcome::ApplyOutcome;
use atago_admit::process::apply_event_with_retry;
use atago_admit::session::{begin_worker_tx, WorkerSession};
use atago_admit::signer::SealSigner;
use atago_core::actor_record::ActorStatus;
use atago_core::decision::Decision;
use atago_core::device_record::DeviceStatus;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::reversal_check::ParentLookup;
use ed25519_dalek::{Signer, SigningKey};
use postgres::{Client, NoTls};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SEAL_KEY_ID: &str = "test-seal-6d1";
const SEAL_SEED: [u8; 32] = [7u8; 32];
const KIND_EVENT: u8 = 0xEB;
const KIND_DEVICE: u8 = 0xDE;
const KIND_SESSION: u8 = 0x5F;
const KIND_ENTRY: u8 = 0xEF;
const KIND_ACTOR: u8 = 0xAC;
const KIND_CERT: u8 = 0xCE;
const BASE_OCCURRED_AT_US: i64 = 1_700_000_000_000_000;
const ISSUED_BASE_US: i64 = 1_700_000_000_000_000;
const ED_KEY_BYTE: u8 = 0x01;
const MLDSA_LEN: usize = 1952;

// ---------- ids ----------

fn id(kind: u8, tenant: u8, n: u8, k: u8) -> [u8; 16] {
    let mut bytes = [tenant; 16];
    bytes[0] = kind;
    bytes[14] = n;
    bytes[15] = k;
    bytes
}

fn tenant_id(t: u8) -> [u8; 16] {
    [t; 16]
}

fn device_of(t: u8, n: u8) -> DeviceId {
    DeviceId::from_bytes(id(KIND_DEVICE, t, n, 0))
}

fn actor_of(t: u8, n: u8) -> ActorId {
    ActorId::from_bytes(id(KIND_ACTOR, t, n, 0))
}

// ---------- connections ----------

fn connect_superuser() -> Result<Client, Box<dyn std::error::Error>> {
    let url = std::env::var("ATAGO_TEST_DATABASE_URL")?;
    Ok(Client::connect(&url, NoTls)?)
}

fn connect_worker() -> Result<Client, Box<dyn std::error::Error>> {
    let mut client = connect_superuser()?;
    client.batch_execute("SET ROLE atago_admit")?;
    Ok(client)
}

// ---------- seed (superuser) ----------

/// Tenant, seal key, device 0 (ACTIVE, with an ML-DSA key) and an active WORKER session.
fn seed_tenant(admin: &mut Client, t: u8) -> Result<WorkerSession, Box<dyn std::error::Error>> {
    let tenant = tenant_id(t);
    let session_id = id(KIND_SESSION, t, 0, 0);
    let device = id(KIND_DEVICE, t, 0, 0);
    let tenant_bytes: &[u8] = &tenant;
    let session_bytes: &[u8] = &session_id;
    let device_bytes: &[u8] = &device;
    let seal_pub = SigningKey::from_bytes(&SEAL_SEED)
        .verifying_key()
        .to_bytes();
    let seal_pub_bytes: &[u8] = &seal_pub;

    admin.execute(
        "INSERT INTO atago.tenants (tenant_id, name) \
         VALUES (encode($1::bytea, 'hex')::uuid, 'Lookup test tenant')",
        &[&tenant_bytes],
    )?;
    admin.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub) VALUES ($1, $2) \
         ON CONFLICT (key_id) DO NOTHING",
        &[&SEAL_KEY_ID, &seal_pub_bytes],
    )?;
    insert_device(admin, t, 0, "ACTIVE", Some(vec![0x02; MLDSA_LEN]))?;
    admin.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, \
                                     expires_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                 encode($3::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, 'WORKER', \
                 now() + interval '1 hour')",
        &[&session_bytes, &tenant_bytes, &device_bytes],
    )?;
    Ok(WorkerSession {
        session_id,
        tenant_id: tenant,
    })
}

fn insert_device(
    admin: &mut Client,
    t: u8,
    n: u8,
    status: &str,
    mldsa: Option<Vec<u8>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let tenant = tenant_id(t);
    let device = id(KIND_DEVICE, t, n, 0);
    let tenant_bytes: &[u8] = &tenant;
    let device_bytes: &[u8] = &device;
    let ed_pub = [ED_KEY_BYTE + n; 32];
    let ed_pub_bytes: &[u8] = &ed_pub;
    admin.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, \
                                           status, lease_expires_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, $5, \
                 now() + interval '1 day')",
        &[&tenant_bytes, &device_bytes, &ed_pub_bytes, &mldsa, &status],
    )?;
    Ok(())
}

fn insert_actor(
    admin: &mut Client,
    t: u8,
    n: u8,
    status: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let tenant = tenant_id(t);
    let actor = id(KIND_ACTOR, t, n, 0);
    let tenant_bytes: &[u8] = &tenant;
    let actor_bytes: &[u8] = &actor;
    let key = [0x40 + n; 32];
    let key_bytes: &[u8] = &key;
    admin.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4)",
        &[&tenant_bytes, &actor_bytes, &key_bytes, &status],
    )?;
    Ok(())
}

/// `cert_n` picks the cert id, `issued_offset_us` the issue time, `cbor_byte` the content.
fn insert_cert(
    admin: &mut Client,
    t: u8,
    actor_n: u8,
    cert_n: u8,
    issued_offset_us: i64,
    cbor_byte: u8,
) -> Result<(), Box<dyn std::error::Error>> {
    let tenant = tenant_id(t);
    let cert = id(KIND_CERT, t, cert_n, 0);
    let actor = id(KIND_ACTOR, t, actor_n, 0);
    let tenant_bytes: &[u8] = &tenant;
    let cert_bytes: &[u8] = &cert;
    let actor_bytes: &[u8] = &actor;
    let cbor = vec![cbor_byte; 5];
    let sig = vec![cbor_byte; 64];
    let issued = ISSUED_BASE_US + issued_offset_us;
    admin.execute(
        "INSERT INTO atago.capability_certs (tenant_id, cert_id, subject_actor_id, cert_cbor, \
                                             owner_sig_ed25519, issued_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
                 encode($3::bytea, 'hex')::uuid, $4, $5, \
                 timestamptz 'epoch' + $6::bigint * interval '1 microsecond')",
        &[
            &tenant_bytes,
            &cert_bytes,
            &actor_bytes,
            &cbor,
            &sig,
            &issued,
        ],
    )?;
    Ok(())
}

fn set_device_head(
    admin: &mut Client,
    t: u8,
    n: u8,
    head: u8,
) -> Result<(), Box<dyn std::error::Error>> {
    let tenant = tenant_id(t);
    let device = id(KIND_DEVICE, t, n, 0);
    let tenant_bytes: &[u8] = &tenant;
    let device_bytes: &[u8] = &device;
    let head_bytes = [head; 32];
    let head_slice: &[u8] = &head_bytes;
    admin.execute(
        "UPDATE atago.tenant_devices SET device_head_hash = $3 \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
           AND device_id = encode($2::bytea, 'hex')::uuid",
        &[&tenant_bytes, &device_bytes, &head_slice],
    )?;
    Ok(())
}

fn total_rows(admin: &mut Client, t: u8) -> Result<Vec<i64>, Box<dyn std::error::Error>> {
    let tenant = tenant_id(t);
    let tenant_bytes: &[u8] = &tenant;
    let mut counts = Vec::new();
    for table in [
        "tenant_devices",
        "actors",
        "capability_certs",
        "append_only_ledger",
        "pending_causal_events",
        "quarantined_deltas",
        "sync_inbox",
    ] {
        // `table` is a literal from this file, never external input.
        let sql = format!(
            "SELECT count(*) FROM atago.{table} \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid"
        );
        counts.push(
            admin
                .query_one(sql.as_str(), &[&tenant_bytes])?
                .try_get(0)?,
        );
    }
    Ok(counts)
}

// ---------- applying events (to seed the ledger, pending and quarantine) ----------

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

fn inbox_row(t: u8, n: u8) -> InboxRow {
    InboxRow {
        tenant_id: tenant_id(t),
        event_id: id(KIND_EVENT, t, 0, n),
        device_id: id(KIND_DEVICE, t, 0, 0),
        prev_hash: [n; 32],
        occurred_at_us: BASE_OCCURRED_AT_US + i64::from(n),
        payload: vec![0xA1, 0x01, n],
        sig_ed25519: [0; 64],
        sig_mldsa65: vec![0; 3309],
        sig_actor_ed25519: [0; 64],
        approver_actor_id: None,
        sig_approver_ed25519: None,
    }
}

fn journal(t: u8, entry_n: u8) -> Vec<JournalRow> {
    vec![
        JournalRow {
            entry_id: id(KIND_ENTRY, t, entry_n, 1),
            account_code: "CASH".to_owned(),
            side: JournalSide::Debit,
            amount_minor: 100,
        },
        JournalRow {
            entry_id: id(KIND_ENTRY, t, entry_n, 2),
            account_code: "SALES".to_owned(),
            side: JournalSide::Credit,
            amount_minor: 100,
        },
    ]
}

fn apply(
    worker: &mut Client,
    session: &WorkerSession,
    event: &AdmittedEvent<'_>,
) -> Result<ApplyOutcome, Box<dyn std::error::Error>> {
    apply_event_with_retry(worker, session, event, &signer())
        .map_err(|failure| format!("seed apply failed: {failure:?}").into())
}

fn applied_to_ledger(
    worker: &mut Client,
    session: &WorkerSession,
    inbox: &InboxRow,
    rows: &[JournalRow],
) -> TestResult {
    let event = AdmittedEvent {
        journal_policy: atago_core::type_registry::JournalPolicy::Required,
        decision: Decision::AdmitLedger,
        inbox,
        new_device_head: Some(Hash32::from_bytes([inbox.event_id[15]; 32])),
        reversal_of: None,
        quarantine_reason: None,
        rows,
    };
    assert_eq!(apply(worker, session, &event)?, ApplyOutcome::Applied);
    Ok(())
}

// ---------- device ----------

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn device_is_found_with_status_keys_and_genesis_head() -> TestResult {
    let t = 0xB1;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    let found = read_device(&mut tx, &device_of(t, 0))?.ok_or("device not found")?;
    assert_eq!(found.record.device_id, device_of(t, 0));
    assert_eq!(found.record.status, DeviceStatus::Active);
    assert_eq!(found.record.ed25519_pub, [ED_KEY_BYTE; 32]);
    assert_eq!(found.record.mldsa65_pub.to_vec(), vec![0x02_u8; MLDSA_LEN]);
    assert_eq!(found.head, Hash32::ZERO);
    tx.rollback()?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn device_statuses_and_a_non_zero_head_are_read_exactly() -> TestResult {
    let t = 0xB2;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    insert_device(&mut admin, t, 1, "STALE", Some(vec![0x03; MLDSA_LEN]))?;
    insert_device(&mut admin, t, 2, "REVOKED", Some(vec![0x04; MLDSA_LEN]))?;
    set_device_head(&mut admin, t, 2, 0x5A)?;
    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    let stale = read_device(&mut tx, &device_of(t, 1))?.ok_or("stale device not found")?;
    assert_eq!(stale.record.status, DeviceStatus::Stale);
    assert_eq!(stale.head, Hash32::ZERO);
    let revoked = read_device(&mut tx, &device_of(t, 2))?.ok_or("revoked device not found")?;
    assert_eq!(revoked.record.status, DeviceStatus::Revoked);
    assert_eq!(revoked.head, Hash32::from_bytes([0x5A; 32]));
    tx.rollback()?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn unknown_device_and_other_tenant_device_are_none() -> TestResult {
    let t = 0xB3;
    let other = 0xB4;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    seed_tenant(&mut admin, other)?;
    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    assert_eq!(read_device(&mut tx, &device_of(t, 9))?, None);
    assert_eq!(read_device(&mut tx, &device_of(other, 0))?, None);
    tx.rollback()?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn device_without_mldsa_key_is_an_error_not_none() -> TestResult {
    let t = 0xB5;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    insert_device(&mut admin, t, 1, "ACTIVE", None)?;
    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    let result = read_device(&mut tx, &device_of(t, 1));
    assert_eq!(result, Err(WorkerError::InvalidDatabaseValue));
    tx.rollback()?;
    Ok(())
}

// ---------- actor ----------

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn actor_is_found_and_unknown_or_other_tenant_actor_is_none() -> TestResult {
    let t = 0xB6;
    let other = 0xB7;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    seed_tenant(&mut admin, other)?;
    insert_actor(&mut admin, t, 1, "ACTIVE")?;
    insert_actor(&mut admin, other, 1, "ACTIVE")?;
    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    let found = read_actor(&mut tx, &actor_of(t, 1))?.ok_or("actor not found")?;
    assert_eq!(found.actor_id, actor_of(t, 1));
    assert_eq!(found.ed25519_pub, [0x41; 32]);
    assert_eq!(read_actor(&mut tx, &actor_of(t, 2))?, None);
    assert_eq!(read_actor(&mut tx, &actor_of(other, 1))?, None);
    tx.rollback()?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn suspended_and_revoked_actors_are_still_returned_todo_spec() -> TestResult {
    let t = 0xB8;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    insert_actor(&mut admin, t, 1, "SUSPENDED")?;
    insert_actor(&mut admin, t, 2, "REVOKED")?;
    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    let suspended = read_actor(&mut tx, &actor_of(t, 1))?.ok_or("suspended actor missing")?;
    let revoked = read_actor(&mut tx, &actor_of(t, 2))?.ok_or("revoked actor missing")?;
    assert_eq!(suspended.status, ActorStatus::Suspended);
    assert_eq!(revoked.status, ActorStatus::Revoked);
    tx.rollback()?;
    Ok(())
}

// ---------- certificate ----------

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn latest_certificate_by_issued_at_wins() -> TestResult {
    let t = 0xB9;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    insert_cert(&mut admin, t, 1, 1, 0, 0xA1)?;
    insert_cert(&mut admin, t, 1, 2, 2_000_000, 0xA2)?;
    insert_cert(&mut admin, t, 1, 3, 1_000_000, 0xA3)?;
    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    let found = read_latest_cert(&mut tx, &actor_of(t, 1))?.ok_or("certificate not found")?;
    assert_eq!(found.cert_cbor, vec![0xA2_u8; 5]);
    assert_eq!(found.owner_sig, [0xA2_u8; 64]);
    tx.rollback()?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn equal_issued_at_is_broken_by_the_larger_cert_id() -> TestResult {
    let t = 0xBA;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    // Same issue time; cert ids differ in byte 14 (1, 3, 2). Insertion order is not id order.
    insert_cert(&mut admin, t, 1, 1, 0, 0xB1)?;
    insert_cert(&mut admin, t, 1, 3, 0, 0xB3)?;
    insert_cert(&mut admin, t, 1, 2, 0, 0xB2)?;
    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    let found = read_latest_cert(&mut tx, &actor_of(t, 1))?.ok_or("certificate not found")?;
    assert_eq!(found.cert_cbor, vec![0xB3_u8; 5]);
    tx.rollback()?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn certificate_of_another_actor_or_tenant_is_not_returned() -> TestResult {
    let t = 0xBB;
    let other = 0xBC;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    seed_tenant(&mut admin, other)?;
    insert_cert(&mut admin, t, 2, 1, 0, 0xC1)?;
    insert_cert(&mut admin, other, 1, 1, 0, 0xC2)?;
    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    assert_eq!(read_latest_cert(&mut tx, &actor_of(t, 1))?, None);
    assert_eq!(read_latest_cert(&mut tx, &actor_of(other, 1))?, None);
    tx.rollback()?;
    Ok(())
}

// ---------- parent evidence ----------

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn parent_applied_in_the_ledger_is_found_and_the_evidence_carries_its_id() -> TestResult {
    let t = 0xBD;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    let mut worker = connect_worker()?;
    let parent = inbox_row(t, 1);
    applied_to_ledger(&mut worker, &session, &parent, &journal(t, 1))?;

    let parent_id = EventId::from_bytes(parent.event_id);
    let mut tx = begin_worker_tx(&mut worker, &session)?;
    let evidence = read_parent_evidence(&mut tx, &parent_id)?;
    assert_eq!(evidence.parent, parent_id);
    assert_eq!(evidence.lookup, ParentLookup::Found);
    tx.rollback()?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn absent_parent_is_not_found() -> TestResult {
    let t = 0xBE;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    let mut worker = connect_worker()?;
    let missing = EventId::from_bytes(id(KIND_EVENT, t, 0, 77));

    let mut tx = begin_worker_tx(&mut worker, &session)?;
    let evidence = read_parent_evidence(&mut tx, &missing)?;
    assert_eq!(evidence.parent, missing);
    assert_eq!(evidence.lookup, ParentLookup::NotFound);
    tx.rollback()?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn parent_only_quarantined_or_only_pending_is_not_found() -> TestResult {
    let t = 0xBF;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    let mut worker = connect_worker()?;

    let held = inbox_row(t, 1);
    let quarantined = AdmittedEvent {
        journal_policy: atago_core::type_registry::JournalPolicy::Required,
        decision: Decision::Quarantine,
        inbox: &held,
        new_device_head: Some(Hash32::from_bytes([1; 32])),
        reversal_of: None,
        quarantine_reason: Some(QuarantineReason::RevokedOrStaleDevice),
        rows: &[],
    };
    assert_eq!(
        apply(&mut worker, &session, &quarantined)?,
        ApplyOutcome::Quarantined
    );

    let waiting = inbox_row(t, 2);
    let pending = AdmittedEvent {
        journal_policy: atago_core::type_registry::JournalPolicy::Required,
        decision: Decision::PendingCausal,
        inbox: &waiting,
        new_device_head: Some(Hash32::from_bytes([2; 32])),
        reversal_of: Some(EventId::from_bytes(id(KIND_EVENT, t, 0, 99))),
        quarantine_reason: None,
        rows: &[],
    };
    assert_eq!(
        apply(&mut worker, &session, &pending)?,
        ApplyOutcome::PendingRecorded
    );

    let mut tx = begin_worker_tx(&mut worker, &session)?;
    let quarantined_evidence = read_parent_evidence(&mut tx, &EventId::from_bytes(held.event_id))?;
    let pending_evidence = read_parent_evidence(&mut tx, &EventId::from_bytes(waiting.event_id))?;
    assert_eq!(quarantined_evidence.lookup, ParentLookup::NotFound);
    assert_eq!(pending_evidence.lookup, ParentLookup::NotFound);
    tx.rollback()?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn parent_in_another_tenant_ledger_is_not_found() -> TestResult {
    let t = 0xC3;
    let other = 0xC4;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    let other_session = seed_tenant(&mut admin, other)?;
    let mut worker = connect_worker()?;
    let foreign = inbox_row(other, 1);
    applied_to_ledger(&mut worker, &other_session, &foreign, &journal(other, 1))?;

    let mut tx = begin_worker_tx(&mut worker, &session)?;
    let evidence = read_parent_evidence(&mut tx, &EventId::from_bytes(foreign.event_id))?;
    assert_eq!(evidence.lookup, ParentLookup::NotFound);
    tx.rollback()?;
    Ok(())
}

// ---------- no writes ----------

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn readers_change_no_table() -> TestResult {
    let t = 0xC1;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    insert_actor(&mut admin, t, 1, "ACTIVE")?;
    insert_cert(&mut admin, t, 1, 1, 0, 0xD1)?;
    let mut worker = connect_worker()?;
    let before = total_rows(&mut admin, t)?;

    let mut tx = begin_worker_tx(&mut worker, &session)?;
    let _ = read_device(&mut tx, &device_of(t, 0))?;
    let _ = read_actor(&mut tx, &actor_of(t, 1))?;
    let _ = read_latest_cert(&mut tx, &actor_of(t, 1))?;
    let _ = read_parent_evidence(&mut tx, &EventId::from_bytes(id(KIND_EVENT, t, 0, 5)))?;
    tx.commit()?;

    assert_eq!(total_rows(&mut admin, t)?, before);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn worker_role_can_read_each_table_the_readers_use() -> TestResult {
    let t = 0xC2;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    insert_actor(&mut admin, t, 1, "ACTIVE")?;
    insert_cert(&mut admin, t, 1, 1, 0, 0xD2)?;
    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    // A permission error would surface as `DatabasePermissionDenied` instead of a value.
    assert!(read_device(&mut tx, &device_of(t, 0))?.is_some());
    assert!(read_actor(&mut tx, &actor_of(t, 1))?.is_some());
    assert!(read_latest_cert(&mut tx, &actor_of(t, 1))?.is_some());
    tx.rollback()?;
    Ok(())
}

// ---------- event in the ledger (Step 6F-2b, ADR-0090) ----------

fn event_in_ledger(
    worker: &mut Client,
    session: &WorkerSession,
    event_id: &[u8; 16],
) -> Result<bool, Box<dyn std::error::Error>> {
    let mut tx = begin_worker_tx(worker, session)?;
    let found = read_event_in_ledger(&mut tx, event_id)?;
    tx.rollback()?;
    Ok(found)
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn event_in_ledger_is_true_and_reading_writes_nothing() -> TestResult {
    let t = 0x31;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    let mut worker = connect_worker()?;
    let applied = inbox_row(t, 1);
    applied_to_ledger(&mut worker, &session, &applied, &journal(t, 1))?;

    let before = total_rows(&mut admin, t)?;
    assert!(event_in_ledger(&mut worker, &session, &applied.event_id)?);
    assert_eq!(
        total_rows(&mut admin, t)?,
        before,
        "the reader writes nothing"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn absent_event_is_false_even_when_the_tenant_has_other_events() -> TestResult {
    let t = 0x32;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    let mut worker = connect_worker()?;
    let applied = inbox_row(t, 1);
    applied_to_ledger(&mut worker, &session, &applied, &journal(t, 1))?;
    let missing = id(KIND_EVENT, t, 0, 77);

    assert!(event_in_ledger(&mut worker, &session, &applied.event_id)?);
    assert!(!event_in_ledger(&mut worker, &session, &missing)?);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn event_of_another_tenant_is_not_visible() -> TestResult {
    let (t1, t2) = (0x33, 0x34);
    let mut admin = connect_superuser()?;
    let first = seed_tenant(&mut admin, t1)?;
    let second = seed_tenant(&mut admin, t2)?;
    let mut worker = connect_worker()?;
    let applied = inbox_row(t1, 1);
    applied_to_ledger(&mut worker, &first, &applied, &journal(t1, 1))?;

    assert!(event_in_ledger(&mut worker, &first, &applied.event_id)?);
    assert!(!event_in_ledger(&mut worker, &second, &applied.event_id)?);
    Ok(())
}

// ---------- event already recorded: ledger, pending, quarantine (Step 6F-2c) ----------

fn event_already_recorded(
    worker: &mut Client,
    session: &WorkerSession,
    event_id: &[u8; 16],
) -> Result<bool, Box<dyn std::error::Error>> {
    let mut tx = begin_worker_tx(worker, session)?;
    let found = read_event_already_recorded(&mut tx, event_id)?;
    tx.rollback()?;
    Ok(found)
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn event_pending_is_recorded_and_reading_writes_nothing() -> TestResult {
    let t = 0x35;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    let mut worker = connect_worker()?;
    let waiting = inbox_row(t, 1);
    let pending = AdmittedEvent {
        journal_policy: atago_core::type_registry::JournalPolicy::Required,
        decision: Decision::PendingCausal,
        inbox: &waiting,
        new_device_head: Some(Hash32::from_bytes([1; 32])),
        reversal_of: Some(EventId::from_bytes(id(KIND_EVENT, t, 0, 99))),
        quarantine_reason: None,
        rows: &[],
    };
    assert_eq!(
        apply(&mut worker, &session, &pending)?,
        ApplyOutcome::PendingRecorded
    );

    let before = total_rows(&mut admin, t)?;
    assert!(event_already_recorded(
        &mut worker,
        &session,
        &waiting.event_id
    )?);
    assert_eq!(total_rows(&mut admin, t)?, before);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn event_quarantined_is_recorded_and_reading_writes_nothing() -> TestResult {
    let t = 0x36;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    let mut worker = connect_worker()?;
    let held = inbox_row(t, 1);
    let quarantined = AdmittedEvent {
        journal_policy: atago_core::type_registry::JournalPolicy::Required,
        decision: Decision::Quarantine,
        inbox: &held,
        new_device_head: Some(Hash32::from_bytes([1; 32])),
        reversal_of: None,
        quarantine_reason: Some(QuarantineReason::RevokedOrStaleDevice),
        rows: &[],
    };
    assert_eq!(
        apply(&mut worker, &session, &quarantined)?,
        ApplyOutcome::Quarantined
    );

    let before = total_rows(&mut admin, t)?;
    assert!(event_already_recorded(
        &mut worker,
        &session,
        &held.event_id
    )?);
    assert_eq!(total_rows(&mut admin, t)?, before);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn absent_event_is_false_even_with_ledger_pending_and_quarantine_rows() -> TestResult {
    let t = 0x37;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    let mut worker = connect_worker()?;

    let applied = inbox_row(t, 1);
    applied_to_ledger(&mut worker, &session, &applied, &journal(t, 1))?;

    let held = inbox_row(t, 2);
    let quarantined = AdmittedEvent {
        journal_policy: atago_core::type_registry::JournalPolicy::Required,
        decision: Decision::Quarantine,
        inbox: &held,
        new_device_head: Some(Hash32::from_bytes([2; 32])),
        reversal_of: None,
        quarantine_reason: Some(QuarantineReason::RevokedOrStaleDevice),
        rows: &[],
    };
    assert_eq!(
        apply(&mut worker, &session, &quarantined)?,
        ApplyOutcome::Quarantined
    );

    let waiting = inbox_row(t, 3);
    let pending = AdmittedEvent {
        journal_policy: atago_core::type_registry::JournalPolicy::Required,
        decision: Decision::PendingCausal,
        inbox: &waiting,
        new_device_head: Some(Hash32::from_bytes([3; 32])),
        reversal_of: Some(EventId::from_bytes(id(KIND_EVENT, t, 0, 99))),
        quarantine_reason: None,
        rows: &[],
    };
    assert_eq!(
        apply(&mut worker, &session, &pending)?,
        ApplyOutcome::PendingRecorded
    );

    let missing = id(KIND_EVENT, t, 0, 77);
    assert!(event_already_recorded(
        &mut worker,
        &session,
        &applied.event_id
    )?);
    assert!(event_already_recorded(
        &mut worker,
        &session,
        &held.event_id
    )?);
    assert!(event_already_recorded(
        &mut worker,
        &session,
        &waiting.event_id
    )?);
    assert!(!event_already_recorded(&mut worker, &session, &missing)?);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn pending_and_quarantined_events_of_another_tenant_are_not_visible() -> TestResult {
    let (t1, t2) = (0x38, 0x39);
    let mut admin = connect_superuser()?;
    let first = seed_tenant(&mut admin, t1)?;
    let second = seed_tenant(&mut admin, t2)?;
    let mut worker = connect_worker()?;

    let waiting = inbox_row(t1, 1);
    let pending = AdmittedEvent {
        journal_policy: atago_core::type_registry::JournalPolicy::Required,
        decision: Decision::PendingCausal,
        inbox: &waiting,
        new_device_head: Some(Hash32::from_bytes([1; 32])),
        reversal_of: Some(EventId::from_bytes(id(KIND_EVENT, t1, 0, 99))),
        quarantine_reason: None,
        rows: &[],
    };
    assert_eq!(
        apply(&mut worker, &first, &pending)?,
        ApplyOutcome::PendingRecorded
    );

    let held = inbox_row(t1, 2);
    let quarantined = AdmittedEvent {
        journal_policy: atago_core::type_registry::JournalPolicy::Required,
        decision: Decision::Quarantine,
        inbox: &held,
        new_device_head: Some(Hash32::from_bytes([2; 32])),
        reversal_of: None,
        quarantine_reason: Some(QuarantineReason::RevokedOrStaleDevice),
        rows: &[],
    };
    assert_eq!(
        apply(&mut worker, &first, &quarantined)?,
        ApplyOutcome::Quarantined
    );

    assert!(event_already_recorded(
        &mut worker,
        &first,
        &waiting.event_id
    )?);
    assert!(event_already_recorded(&mut worker, &first, &held.event_id)?);
    assert!(!event_already_recorded(
        &mut worker,
        &second,
        &waiting.event_id
    )?);
    assert!(!event_already_recorded(
        &mut worker,
        &second,
        &held.event_id
    )?);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn revoked_certificate_is_returned_with_revoked_flag_and_tenant_isolated() -> TestResult {
    let (t, other) = (0x3A, 0x3B);
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    seed_tenant(&mut admin, other)?;
    insert_actor(&mut admin, t, 1, "ACTIVE")?;
    insert_actor(&mut admin, other, 1, "ACTIVE")?;

    insert_cert(&mut admin, t, 1, 1, 0, 0xE1)?;
    insert_cert(&mut admin, t, 1, 2, 1_000_000, 0xE2)?;
    insert_cert(&mut admin, other, 1, 2, 1_000_000, 0xE3)?;

    let tb: &[u8] = &tenant_id(t);
    let cb: &[u8] = &id(KIND_CERT, t, 2, 0);
    let ab: &[u8] = &id(KIND_ACTOR, t, 1, 0);
    admin.execute(
        "INSERT INTO atago.capability_cert_revocations (tenant_id, cert_id, revoked_by_actor_id)          VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid)",
        &[&tb, &cb, &ab],
    )?;

    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;
    let latest = read_latest_cert(&mut tx, &actor_of(t, 1))?.ok_or("latest cert missing")?;
    assert_eq!(latest.cert_cbor, vec![0xE2_u8; 5]);
    assert!(latest.revoked);

    let all = read_all_certs(&mut tx, &actor_of(t, 1))?;
    assert_eq!(all.len(), 2);
    assert!(all[0].revoked);
    assert!(!all[1].revoked);
    tx.rollback()?;

    let other_session = WorkerSession {
        session_id: id(KIND_SESSION, other, 0, 0),
        tenant_id: tenant_id(other),
    };
    let mut tx_other = begin_worker_tx(&mut worker, &other_session)?;
    let other_latest =
        read_latest_cert(&mut tx_other, &actor_of(other, 1))?.ok_or("other cert missing")?;
    assert!(!other_latest.revoked);
    tx_other.rollback()?;
    Ok(())
}
