//! Database tests for Step 6D-2 `gather_material` (ADR-0084).
//!
//! Run through scripts/test_db_worker.sh. All tests are ignored during ordinary `cargo test`
//! because they need an isolated temporary PostgreSQL cluster with the `atago_ed25519`
//! extension. The seal key is a TEST key from a fixed seed: not a secret, never for production.
//!
//! Proves that `gather_material` runs as the `atago_admit` role under RLS, takes the tenant from
//! the verified transaction, stops on every reader or port error, and writes nothing. Helpers
//! are copied from `db_lookup.rs` on purpose: there is no shared test module yet.

use atago_admit::admit_input::{build_admit_input, AdmitContext};
use atago_admit::admit_material::gather_material;
use atago_admit::apply::AdmittedEvent;
use atago_admit::error::WorkerError;
use atago_admit::inbox::InboxRow;
use atago_admit::outcome::ApplyOutcome;
use atago_admit::owner_keys::TrustedOwnerKeys;
use atago_admit::process::apply_event_with_retry;
use atago_admit::session::{begin_worker_tx, WorkerSession};
use atago_admit::signer::SealSigner;
use atago_core::admit::admit;
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::OfflinePolicy;
use atago_core::constants::{KEY_ACTOR_ID, KEY_BODY, KEY_REVERSAL_OF, KEY_SCHEMA, KEY_TYPE};
use atago_core::decision::{Decision, RejectCode};
use atago_core::device_record::DeviceStatus;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::payload::encode_payload;
use atago_core::reversal_check::ParentLookup;
use atago_core::type_registry::TypeRegistry;
use ed25519_dalek::{Signer, SigningKey};
use postgres::{Client, NoTls};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SEAL_KEY_ID: &str = "test-seal-6d2";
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
const EVENT_TYPE: &str = "test.event";
const OWNER_KEY: [u8; 32] = [0x77; 32];
/// Tenant that the inbox row wrongly claims; it is never the verified tenant.
const FOREIGN_TENANT_BYTE: u8 = 0xFE;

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

// Counts only the rows of one tenant: other tests run in parallel on the same
// cluster and seed their own tenants, so a cross-tenant count is racy.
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

// ---------- gathering helpers ----------

/// Owner key port with a fixed answer.
struct FixedOwnerKeys(Result<Option<[u8; 32]>, WorkerError>);

impl TrustedOwnerKeys for FixedOwnerKeys {
    fn owner_pub(&self, _tenant_id: &[u8; 16]) -> Result<Option<[u8; 32]>, WorkerError> {
        self.0.clone()
    }
}

fn owner_keys() -> FixedOwnerKeys {
    FixedOwnerKeys(Ok(Some(OWNER_KEY)))
}

fn actor_payload(t: u8, actor_n: u8) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(encode_payload(1, EVENT_TYPE, &actor_of(t, actor_n))?)
}

fn reversal_payload(
    t: u8,
    actor_n: u8,
    parent: &[u8; 16],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let actor = id(KIND_ACTOR, t, actor_n, 0);
    let body = CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(&actor)),
        (KEY_REVERSAL_OF, CborValue::Bytes(parent)),
    ]);
    let root = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(1)),
        (KEY_TYPE, CborValue::Text(EVENT_TYPE)),
        (KEY_BODY, body),
    ]);
    Ok(encode(&root)?)
}

/// Inbox row of device 0 that claims a foreign tenant on purpose.
fn event_row(t: u8, n: u8, payload: Vec<u8>) -> InboxRow {
    let mut row = inbox_row(t, n);
    row.tenant_id = tenant_id(FOREIGN_TENANT_BYTE);
    row.payload = payload;
    row
}

// ---------- complete material ----------

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn complete_material_for_an_ordinary_event() -> TestResult {
    let t = 0xF1;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    insert_actor(&mut admin, t, 1, "ACTIVE")?;
    insert_cert(&mut admin, t, 1, 1, 0, 0xA1)?;
    set_device_head(&mut admin, t, 0, 0x5A)?;
    let inbox = event_row(t, 1, actor_payload(t, 1)?);
    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    let material = gather_material(&mut tx, &inbox, &owner_keys())?;
    assert_eq!(material.tenant_id, tenant_id(t));
    assert_ne!(material.tenant_id, inbox.tenant_id);
    assert_eq!(material.owner_pub, OWNER_KEY);
    let device = material.device.ok_or("device missing")?;
    assert_eq!(device.record.device_id, device_of(t, 0));
    assert_eq!(device.record.status, DeviceStatus::Active);
    assert_eq!(device.head, Hash32::from_bytes([0x5A; 32]));
    assert_eq!(material.actor.map(|a| a.actor_id), Some(actor_of(t, 1)));
    let cert = material.actor_cert.ok_or("certificate missing")?;
    assert_eq!(cert.cert_cbor, vec![0xA1_u8; 5]);
    assert_eq!(material.approver, None);
    assert_eq!(material.parent, None);
    tx.rollback()?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn gathering_writes_nothing() -> TestResult {
    let t = 0xF2;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    insert_actor(&mut admin, t, 1, "ACTIVE")?;
    insert_actor(&mut admin, t, 2, "ACTIVE")?;
    insert_cert(&mut admin, t, 1, 1, 0, 0xA1)?;
    insert_cert(&mut admin, t, 2, 2, 0, 0xA2)?;
    let parent = EventId::from_bytes(id(KIND_EVENT, t, 0, 90));
    let mut inbox = event_row(t, 1, reversal_payload(t, 1, parent.as_bytes())?);
    inbox.approver_actor_id = Some(id(KIND_ACTOR, t, 2, 0));
    let before = total_rows(&mut admin, t)?;
    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    gather_material(&mut tx, &inbox, &owner_keys())?;
    tx.rollback()?;
    assert_eq!(total_rows(&mut admin, t)?, before);
    Ok(())
}

// ---------- device, actor, certificate ----------

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn missing_device_and_missing_actor_are_none() -> TestResult {
    let t = 0xF3;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    let mut inbox = event_row(t, 1, actor_payload(t, 1)?);
    inbox.device_id = id(KIND_DEVICE, t, 9, 0);
    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    let material = gather_material(&mut tx, &inbox, &owner_keys())?;
    assert_eq!(material.device, None);
    assert_eq!(material.actor, None);
    assert_eq!(material.actor_cert, None);
    tx.rollback()?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn an_actor_without_a_certificate_has_the_record_and_no_certificate() -> TestResult {
    let t = 0xF4;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    insert_actor(&mut admin, t, 1, "ACTIVE")?;
    let inbox = event_row(t, 1, actor_payload(t, 1)?);
    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    let material = gather_material(&mut tx, &inbox, &owner_keys())?;
    assert!(material.actor.is_some());
    assert_eq!(material.actor_cert, None);
    tx.rollback()?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn an_unreadable_payload_skips_actor_and_parent_but_still_reads_the_device() -> TestResult {
    let t = 0xF5;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    insert_actor(&mut admin, t, 1, "ACTIVE")?;
    insert_cert(&mut admin, t, 1, 1, 0, 0xA1)?;
    let inbox = event_row(t, 1, vec![0xFF, 0x00, 0x13]);
    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    let material = gather_material(&mut tx, &inbox, &owner_keys())?;
    assert!(material.device.is_some());
    assert_eq!(material.actor, None);
    assert_eq!(material.actor_cert, None);
    assert_eq!(material.parent, None);
    tx.rollback()?;
    Ok(())
}

// ---------- approver ----------

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn a_complete_approver_is_read_with_its_own_record_and_certificate() -> TestResult {
    let t = 0xF6;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    insert_actor(&mut admin, t, 1, "ACTIVE")?;
    insert_cert(&mut admin, t, 1, 1, 0, 0xA1)?;
    insert_actor(&mut admin, t, 2, "ACTIVE")?;
    insert_cert(&mut admin, t, 2, 2, 0, 0xA2)?;
    let mut inbox = event_row(t, 1, actor_payload(t, 1)?);
    inbox.approver_actor_id = Some(id(KIND_ACTOR, t, 2, 0));
    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    let material = gather_material(&mut tx, &inbox, &owner_keys())?;
    let (record, cert) = material.approver.ok_or("approver missing")?;
    assert_eq!(record.actor_id, actor_of(t, 2));
    assert_eq!(cert.cert_cbor, vec![0xA2_u8; 5]);
    tx.rollback()?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn an_approver_without_a_certificate_or_without_a_record_is_none() -> TestResult {
    let t = 0xF7;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    insert_actor(&mut admin, t, 1, "ACTIVE")?;
    insert_cert(&mut admin, t, 1, 1, 0, 0xA1)?;
    insert_actor(&mut admin, t, 2, "ACTIVE")?;
    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    let mut no_cert = event_row(t, 1, actor_payload(t, 1)?);
    no_cert.approver_actor_id = Some(id(KIND_ACTOR, t, 2, 0));
    let material = gather_material(&mut tx, &no_cert, &owner_keys())?;
    assert_eq!(material.approver, None);

    let mut no_record = event_row(t, 1, actor_payload(t, 1)?);
    no_record.approver_actor_id = Some(id(KIND_ACTOR, t, 3, 0));
    let material = gather_material(&mut tx, &no_record, &owner_keys())?;
    assert_eq!(material.approver, None);
    tx.rollback()?;
    Ok(())
}

// ---------- parent evidence ----------

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn a_reversal_whose_parent_is_in_the_ledger_has_found_evidence() -> TestResult {
    let t = 0xF8;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    insert_actor(&mut admin, t, 1, "ACTIVE")?;
    let mut worker = connect_worker()?;
    let parent_row = inbox_row(t, 1);
    applied_to_ledger(&mut worker, &session, &parent_row, &journal(t, 1))?;
    let inbox = event_row(t, 2, reversal_payload(t, 1, &parent_row.event_id)?);
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    let material = gather_material(&mut tx, &inbox, &owner_keys())?;
    let evidence = material.parent.ok_or("evidence missing")?;
    assert_eq!(evidence.parent, EventId::from_bytes(parent_row.event_id));
    assert_eq!(evidence.lookup, ParentLookup::Found);
    tx.rollback()?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn a_reversal_whose_parent_is_absent_has_not_found_evidence() -> TestResult {
    let t = 0xF9;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    insert_actor(&mut admin, t, 1, "ACTIVE")?;
    let missing = id(KIND_EVENT, t, 0, 77);
    let inbox = event_row(t, 1, reversal_payload(t, 1, &missing)?);
    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    let material = gather_material(&mut tx, &inbox, &owner_keys())?;
    let evidence = material.parent.ok_or("evidence missing")?;
    assert_eq!(evidence.parent, EventId::from_bytes(missing));
    assert_eq!(evidence.lookup, ParentLookup::NotFound);
    tx.rollback()?;
    Ok(())
}

// ---------- errors stop the gathering ----------

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn a_tenant_without_an_owner_key_is_an_error_and_not_a_zero_key() -> TestResult {
    let t = 0xFA;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    let inbox = event_row(t, 1, actor_payload(t, 1)?);
    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    let result = gather_material(&mut tx, &inbox, &FixedOwnerKeys(Ok(None)));
    assert_eq!(result, Err(WorkerError::OwnerKeyUnavailable));
    tx.rollback()?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn an_owner_key_port_failure_is_passed_on_unchanged() -> TestResult {
    let t = 0xFB;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    let inbox = event_row(t, 1, actor_payload(t, 1)?);
    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    let keys = FixedOwnerKeys(Err(WorkerError::DatabaseUnavailable));
    let result = gather_material(&mut tx, &inbox, &keys);
    assert_eq!(result, Err(WorkerError::DatabaseUnavailable));
    tx.rollback()?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn a_reader_error_stops_the_gathering() -> TestResult {
    let t = 0xFC;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    insert_device(&mut admin, t, 1, "ACTIVE", None)?;
    let mut inbox = event_row(t, 1, actor_payload(t, 1)?);
    inbox.device_id = id(KIND_DEVICE, t, 1, 0);
    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    let result = gather_material(&mut tx, &inbox, &owner_keys());
    assert_eq!(result, Err(WorkerError::InvalidDatabaseValue));
    tx.rollback()?;
    Ok(())
}

// ---------- the material reaches the real admit() ----------

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn material_from_the_database_gives_unknown_device_for_an_unregistered_device() -> TestResult {
    let t = 0xFD;
    let mut admin = connect_superuser()?;
    let session = seed_tenant(&mut admin, t)?;
    insert_actor(&mut admin, t, 1, "ACTIVE")?;
    let mut inbox = event_row(t, 1, actor_payload(t, 1)?);
    inbox.device_id = id(KIND_DEVICE, t, 9, 0);
    let mut registry = TypeRegistry::new();
    registry.register(EVENT_TYPE, &[1])?;
    let mut worker = connect_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    let material = gather_material(&mut tx, &inbox, &owner_keys())?;
    tx.rollback()?;
    let ctx = AdmitContext {
        registry: &registry,
        clock_now_micros: BASE_OCCURRED_AT_US,
        offline_policy: OfflinePolicy::default(),
    };
    let decision = admit(&build_admit_input(&inbox, &material, &ctx));
    assert_eq!(decision, Decision::Reject(RejectCode::UnknownDevice));
    Ok(())
}
