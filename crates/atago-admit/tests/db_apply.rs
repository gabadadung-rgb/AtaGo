//! Database tests for applying an admitted event (Step 6C-2, ADR-0081).
//!
//! Run through scripts/test_db_worker.sh. All tests are ignored during ordinary `cargo test`
//! because they need an isolated temporary PostgreSQL cluster with the `atago_ed25519`
//! extension. The seal key below is a TEST key from a fixed seed: it is not a secret and must
//! never be used outside tests (SAD 4.4, CLAUDE.md 5.5).
//!
//! Proves what 6C-1 could not: the SQL accepts the arguments and seal bytes the worker sends,
//! `read_chain_head` is right at genesis, a real chain collision is retried (scenario 10), and
//! a replay is `ALREADY_APPLIED` with the head unmoved (scenario 11). `mark_processed` is not
//! touched here: it belongs to the event loop (6D).

use atago_admit::apply::{ledger_event_hash, AdmittedEvent, QuarantineReason};
use atago_admit::constants::MAX_CHAIN_RETRIES;
use atago_admit::error::WorkerError;
use atago_admit::inbox::InboxRow;
use atago_admit::outcome::{ApplyFailure, ApplyOutcome};
use atago_admit::process::apply_event_with_retry;
use atago_admit::session::WorkerSession;
use atago_admit::signer::SealSigner;
use atago_admit::unique::UniqueViolationKind;
use atago_core::decision::Decision;
use atago_core::ids::{EventId, Hash32};
use atago_core::journal_rows::{JournalRow, JournalSide};
use ed25519_dalek::{Signer, SigningKey};
use postgres::{Client, NoTls};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type HashPair = (Vec<u8>, Vec<u8>);

const SEAL_KEY_ID: &str = "test-seal-6c2";
const SEAL_SEED: [u8; 32] = [7u8; 32];
const KIND_EVENT: u8 = 0xEA;
const KIND_DEVICE: u8 = 0xDD;
const KIND_SESSION: u8 = 0x5E;
const KIND_ENTRY: u8 = 0xEE;
const BASE_OCCURRED_AT_US: i64 = 1_700_000_000_000_000;
const SQLSTATE_RAISE: &str = "P0001";

// ---------- ids and fixtures ----------

/// Deterministic 16-byte id. `kind` keeps event, device, session and entry ids apart.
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

/// Two balanced rows. `entry_n` picks the entry ids, so a test can reuse another event's ids.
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

/// Any 32 bytes work as a device head: the worker only forwards it. Non-zero and unique per event.
fn new_head(inbox: &InboxRow) -> Hash32 {
    Hash32::from_bytes([inbox.event_id[15]; 32])
}

fn ledger_event<'a>(inbox: &'a InboxRow, rows: &'a [JournalRow]) -> AdmittedEvent<'a> {
    AdmittedEvent {
        decision: Decision::AdmitLedger,
        inbox,
        new_device_head: new_head(inbox),
        reversal_of: None,
        quarantine_reason: None,
        rows,
    }
}

// ---------- test signers ----------

struct TestSigner {
    key: SigningKey,
    calls: Cell<u32>,
    corrupt: bool,
}

impl TestSigner {
    fn new() -> Self {
        Self {
            key: SigningKey::from_bytes(&SEAL_SEED),
            calls: Cell::new(0),
            corrupt: false,
        }
    }

    /// Signs bytes that differ from the seal preimage by one bit.
    fn corrupting() -> Self {
        Self {
            corrupt: true,
            ..Self::new()
        }
    }

    fn calls(&self) -> u32 {
        self.calls.get()
    }
}

impl SealSigner for TestSigner {
    fn key_id(&self) -> &str {
        SEAL_KEY_ID
    }

    fn sign_seal(&self, preimage: &[u8]) -> Result<[u8; 64], WorkerError> {
        self.calls.set(self.calls.get().saturating_add(1));
        let mut message = preimage.to_vec();
        if self.corrupt {
            if let Some(last) = message.last_mut() {
                *last ^= 1;
            }
        }
        Ok(self.key.sign(&message).to_bytes())
    }
}

struct Competitor {
    inbox: InboxRow,
    rows: Vec<JournalRow>,
}

/// Before every seal it signs, commits one competing event through a second connection. The
/// seal is made after `read_chain_head` and before `apply_admitted()`, so the race happens at
/// exactly the point SAD 7.3 item 4 is about, with no sleeps and no threads.
struct RacingSigner {
    inner: TestSigner,
    client: RefCell<Client>,
    session: WorkerSession,
    queue: RefCell<VecDeque<Competitor>>,
}

impl RacingSigner {
    fn calls(&self) -> u32 {
        self.inner.calls()
    }
}

impl SealSigner for RacingSigner {
    fn key_id(&self) -> &str {
        self.inner.key_id()
    }

    fn sign_seal(&self, preimage: &[u8]) -> Result<[u8; 64], WorkerError> {
        let next = self.queue.borrow_mut().pop_front();
        if let Some(competitor) = next {
            let helper = TestSigner::new();
            let event = ledger_event(&competitor.inbox, &competitor.rows);
            let mut client = self.client.borrow_mut();
            // A failing competitor must surface in the test, not hide as a retry.
            apply_event_with_retry(&mut client, &self.session, &event, &helper)
                .map_err(|_| WorkerError::SealSignerUnavailable)?;
        }
        self.inner.sign_seal(preimage)
    }
}

// ---------- connections and seed ----------

fn connect_superuser() -> Result<Client, Box<dyn std::error::Error>> {
    let url = std::env::var("ATAGO_TEST_DATABASE_URL")?;
    Ok(Client::connect(&url, NoTls)?)
}

fn connect_worker() -> Result<Client, Box<dyn std::error::Error>> {
    let mut client = connect_superuser()?;
    client.batch_execute("SET ROLE atago_admit")?;
    Ok(client)
}

/// Tenant, seal key, device, and an active WORKER session. Idempotent for the shared seal key.
fn seed_fixture(admin: &mut Client, t: u8) -> Result<WorkerSession, Box<dyn std::error::Error>> {
    let tenant = tenant_id(t);
    let device = id(KIND_DEVICE, t, 0, 0);
    let session_id = id(KIND_SESSION, t, 0, 0);
    let tenant_bytes: &[u8] = &tenant;
    let device_bytes: &[u8] = &device;
    let session_bytes: &[u8] = &session_id;
    let seal_pub = SigningKey::from_bytes(&SEAL_SEED)
        .verifying_key()
        .to_bytes();
    let seal_pub_bytes: &[u8] = &seal_pub;
    let device_pub = [0x01_u8; 32];
    let device_pub_bytes: &[u8] = &device_pub;

    admin.execute(
        "INSERT INTO atago.tenants (tenant_id, name) \
         VALUES (encode($1::bytea, 'hex')::uuid, 'Apply test tenant')",
        &[&tenant_bytes],
    )?;
    admin.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub) VALUES ($1, $2) \
         ON CONFLICT (key_id) DO NOTHING",
        &[&SEAL_KEY_ID, &seal_pub_bytes],
    )?;
    admin.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, lease_expires_at) \
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, \
                 now() + interval '1 day')",
        &[&tenant_bytes, &device_bytes, &device_pub_bytes],
    )?;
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

// ---------- observations through the superuser connection ----------

fn count_rows(admin: &mut Client, table: &str, t: u8) -> Result<i64, Box<dyn std::error::Error>> {
    let tenant = tenant_id(t);
    let tenant_bytes: &[u8] = &tenant;
    // `table` is a literal from this file, never external input.
    let sql = format!(
        "SELECT count(*) FROM atago.{table} WHERE tenant_id = encode($1::bytea, 'hex')::uuid"
    );
    Ok(admin
        .query_one(sql.as_str(), &[&tenant_bytes])?
        .try_get(0)?)
}

fn chain_head(admin: &mut Client, t: u8) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
    let tenant = tenant_id(t);
    let tenant_bytes: &[u8] = &tenant;
    let row = admin.query_opt(
        "SELECT head_event_hash FROM atago.tenant_chain_heads \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
        &[&tenant_bytes],
    )?;
    Ok(row.map(|r| r.try_get(0)).transpose()?)
}

/// `(prev_event_hash, event_hash)` of a stored ledger event.
fn ledger_hashes(
    admin: &mut Client,
    inbox: &InboxRow,
) -> Result<Option<HashPair>, Box<dyn std::error::Error>> {
    let tenant: &[u8] = &inbox.tenant_id;
    let event: &[u8] = &inbox.event_id;
    let row = admin.query_opt(
        "SELECT prev_event_hash, event_hash FROM atago.append_only_ledger \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
           AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&tenant, &event],
    )?;
    match row {
        Some(r) => Ok(Some((r.try_get(0)?, r.try_get(1)?))),
        None => Ok(None),
    }
}

fn device_head(admin: &mut Client, t: u8) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let tenant = tenant_id(t);
    let device = id(KIND_DEVICE, t, 0, 0);
    let tenant_bytes: &[u8] = &tenant;
    let device_bytes: &[u8] = &device;
    Ok(admin
        .query_one(
            "SELECT device_head_hash FROM atago.tenant_devices \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND device_id = encode($2::bytea, 'hex')::uuid",
            &[&tenant_bytes, &device_bytes],
        )?
        .try_get(0)?)
}

// ---------- tests ----------

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn genesis_event_is_applied_and_moves_both_heads() -> TestResult {
    let t = 0xA1;
    let mut admin = connect_superuser()?;
    let session = seed_fixture(&mut admin, t)?;
    let mut worker = connect_worker()?;
    let signer = TestSigner::new();
    let inbox = inbox_row(t, 1);
    let rows = journal(t, 1);

    let result =
        apply_event_with_retry(&mut worker, &session, &ledger_event(&inbox, &rows), &signer);
    assert_eq!(result, Ok(ApplyOutcome::Applied));

    // No head row yet means genesis: 32 zero bytes (kills a wrong `read_chain_head` default).
    let expected = ledger_event_hash(&Hash32::ZERO, &inbox);
    let stored = ledger_hashes(&mut admin, &inbox)?;
    assert_eq!(stored, Some((vec![0_u8; 32], expected.as_bytes().to_vec())));
    assert_eq!(
        chain_head(&mut admin, t)?,
        Some(expected.as_bytes().to_vec())
    );
    assert_eq!(count_rows(&mut admin, "ledger_entries", t)?, 2);
    assert_eq!(
        device_head(&mut admin, t)?,
        new_head(&inbox).as_bytes().to_vec()
    );
    assert_eq!(signer.calls(), 1);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn second_event_chains_to_the_first() -> TestResult {
    let t = 0xA2;
    let mut admin = connect_superuser()?;
    let session = seed_fixture(&mut admin, t)?;
    let mut worker = connect_worker()?;
    let signer = TestSigner::new();
    let (first, first_rows) = (inbox_row(t, 1), journal(t, 1));
    let (second, second_rows) = (inbox_row(t, 2), journal(t, 2));

    let a = apply_event_with_retry(
        &mut worker,
        &session,
        &ledger_event(&first, &first_rows),
        &signer,
    );
    let b = apply_event_with_retry(
        &mut worker,
        &session,
        &ledger_event(&second, &second_rows),
        &signer,
    );
    assert_eq!(a, Ok(ApplyOutcome::Applied));
    assert_eq!(b, Ok(ApplyOutcome::Applied));

    let first_hash = ledger_event_hash(&Hash32::ZERO, &first);
    let second_hash = ledger_event_hash(&first_hash, &second);
    assert_eq!(
        ledger_hashes(&mut admin, &second)?,
        Some((
            first_hash.as_bytes().to_vec(),
            second_hash.as_bytes().to_vec()
        ))
    );
    assert_eq!(
        chain_head(&mut admin, t)?,
        Some(second_hash.as_bytes().to_vec())
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn replay_is_already_applied_and_the_head_does_not_move() -> TestResult {
    let t = 0xA3;
    let mut admin = connect_superuser()?;
    let session = seed_fixture(&mut admin, t)?;
    let mut worker = connect_worker()?;
    let signer = TestSigner::new();
    let (inbox, rows) = (inbox_row(t, 1), journal(t, 1));

    let first =
        apply_event_with_retry(&mut worker, &session, &ledger_event(&inbox, &rows), &signer);
    assert_eq!(first, Ok(ApplyOutcome::Applied));
    let head_before = chain_head(&mut admin, t)?;
    let stored_before = ledger_hashes(&mut admin, &inbox)?;

    let replay =
        apply_event_with_retry(&mut worker, &session, &ledger_event(&inbox, &rows), &signer);
    assert_eq!(replay, Ok(ApplyOutcome::AlreadyApplied));

    assert_eq!(chain_head(&mut admin, t)?, head_before);
    assert_eq!(ledger_hashes(&mut admin, &inbox)?, stored_before);
    assert_eq!(count_rows(&mut admin, "append_only_ledger", t)?, 1);
    assert_eq!(count_rows(&mut admin, "ledger_entries", t)?, 2);
    Ok(())
}

fn competitor(t: u8, n: u8) -> Competitor {
    Competitor {
        inbox: inbox_row(t, n),
        rows: journal(t, n),
    }
}

fn racing_signer(
    session: &WorkerSession,
    competitors: Vec<Competitor>,
) -> Result<RacingSigner, Box<dyn std::error::Error>> {
    Ok(RacingSigner {
        inner: TestSigner::new(),
        client: RefCell::new(connect_worker()?),
        session: session.clone(),
        queue: RefCell::new(competitors.into()),
    })
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn one_chain_collision_is_retried_once_and_the_chain_stays_linear() -> TestResult {
    let t = 0xA4;
    let mut admin = connect_superuser()?;
    let session = seed_fixture(&mut admin, t)?;
    let rival = competitor(t, 9);
    let rival_inbox = rival.inbox.clone();
    let signer = racing_signer(&session, vec![rival])?;
    let mut worker = connect_worker()?;
    let (inbox, rows) = (inbox_row(t, 1), journal(t, 1));

    let result =
        apply_event_with_retry(&mut worker, &session, &ledger_event(&inbox, &rows), &signer);
    assert_eq!(result, Ok(ApplyOutcome::Applied));
    assert_eq!(signer.calls(), 2, "one failed attempt, one retry");

    let rival_hash = ledger_event_hash(&Hash32::ZERO, &rival_inbox);
    let our_hash = ledger_event_hash(&rival_hash, &inbox);
    assert_eq!(
        ledger_hashes(&mut admin, &rival_inbox)?,
        Some((vec![0_u8; 32], rival_hash.as_bytes().to_vec()))
    );
    assert_eq!(
        ledger_hashes(&mut admin, &inbox)?,
        Some((rival_hash.as_bytes().to_vec(), our_hash.as_bytes().to_vec()))
    );
    assert_eq!(count_rows(&mut admin, "append_only_ledger", t)?, 2);
    assert_eq!(
        chain_head(&mut admin, t)?,
        Some(our_hash.as_bytes().to_vec())
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn chain_collisions_on_every_attempt_exhaust_the_retry_budget() -> TestResult {
    let t = 0xA5;
    let mut admin = connect_superuser()?;
    let session = seed_fixture(&mut admin, t)?;
    let attempts = u32::from(MAX_CHAIN_RETRIES) + 1;
    let rivals: Vec<Competitor> = (0..attempts)
        .map(|index| competitor(t, 20 + u8::try_from(index).unwrap_or(0)))
        .collect();
    let signer = racing_signer(&session, rivals)?;
    let mut worker = connect_worker()?;
    let (inbox, rows) = (inbox_row(t, 1), journal(t, 1));

    let result =
        apply_event_with_retry(&mut worker, &session, &ledger_event(&inbox, &rows), &signer);
    assert_eq!(result, Err(ApplyFailure::RetriesExhausted));
    assert_eq!(signer.calls(), attempts);
    assert_eq!(
        count_rows(&mut admin, "append_only_ledger", t)?,
        i64::from(attempts)
    );
    assert_eq!(ledger_hashes(&mut admin, &inbox)?, None);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn entry_id_collision_across_events_is_not_retried() -> TestResult {
    let t = 0xA6;
    let mut admin = connect_superuser()?;
    let session = seed_fixture(&mut admin, t)?;
    let mut worker = connect_worker()?;
    let (first, first_rows) = (inbox_row(t, 1), journal(t, 1));
    let applied = apply_event_with_retry(
        &mut worker,
        &session,
        &ledger_event(&first, &first_rows),
        &TestSigner::new(),
    );
    assert_eq!(applied, Ok(ApplyOutcome::Applied));
    let head_before = chain_head(&mut admin, t)?;

    // Second event reuses the entry ids of the first one (ADR-0040 item 2).
    let signer = TestSigner::new();
    let (second, clashing_rows) = (inbox_row(t, 2), journal(t, 1));
    let result = apply_event_with_retry(
        &mut worker,
        &session,
        &ledger_event(&second, &clashing_rows),
        &signer,
    );

    assert_eq!(
        result,
        Err(ApplyFailure::Unique(UniqueViolationKind::EntryIdCollision))
    );
    assert_eq!(signer.calls(), 1, "never retried (ADR-0040 item 3)");
    assert_eq!(ledger_hashes(&mut admin, &second)?, None);
    assert_eq!(count_rows(&mut admin, "append_only_ledger", t)?, 1);
    assert_eq!(chain_head(&mut admin, t)?, head_before);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn pending_and_quarantine_are_sealed_with_zero_hashes_and_leave_the_head() -> TestResult {
    let t = 0xA7;
    let mut admin = connect_superuser()?;
    let session = seed_fixture(&mut admin, t)?;
    let mut worker = connect_worker()?;
    let signer = TestSigner::new();

    let pending_inbox = inbox_row(t, 1);
    let pending = AdmittedEvent {
        decision: Decision::PendingCausal,
        inbox: &pending_inbox,
        new_device_head: new_head(&pending_inbox),
        reversal_of: Some(EventId::from_bytes(id(KIND_EVENT, t, 0, 99))),
        quarantine_reason: None,
        rows: &[],
    };
    let pending_result = apply_event_with_retry(&mut worker, &session, &pending, &signer);
    assert_eq!(pending_result, Ok(ApplyOutcome::PendingRecorded));

    let held_inbox = inbox_row(t, 2);
    let held = AdmittedEvent {
        decision: Decision::Quarantine,
        inbox: &held_inbox,
        new_device_head: new_head(&held_inbox),
        reversal_of: None,
        quarantine_reason: Some(QuarantineReason::RevokedOrStaleDevice),
        rows: &[],
    };
    let held_result = apply_event_with_retry(&mut worker, &session, &held, &signer);
    assert_eq!(held_result, Ok(ApplyOutcome::Quarantined));

    assert_eq!(count_rows(&mut admin, "pending_causal_events", t)?, 1);
    assert_eq!(count_rows(&mut admin, "quarantined_deltas", t)?, 1);
    assert_eq!(count_rows(&mut admin, "append_only_ledger", t)?, 0);
    assert_eq!(chain_head(&mut admin, t)?, None);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn wrong_seal_is_refused_by_the_database_without_retry() -> TestResult {
    let t = 0xA8;
    let mut admin = connect_superuser()?;
    let session = seed_fixture(&mut admin, t)?;
    let mut worker = connect_worker()?;
    let signer = TestSigner::corrupting();
    let (inbox, rows) = (inbox_row(t, 1), journal(t, 1));

    let result =
        apply_event_with_retry(&mut worker, &session, &ledger_event(&inbox, &rows), &signer);

    assert_eq!(
        result,
        Err(ApplyFailure::Worker(WorkerError::DatabaseOther {
            sqlstate: SQLSTATE_RAISE.to_owned()
        }))
    );
    assert_eq!(signer.calls(), 1);
    assert_eq!(count_rows(&mut admin, "append_only_ledger", t)?, 0);
    assert_eq!(chain_head(&mut admin, t)?, None);
    Ok(())
}
