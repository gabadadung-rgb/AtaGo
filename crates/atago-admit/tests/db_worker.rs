//! Explicit PostgreSQL integration tests.
//!
//! Run through scripts/test_db_worker.sh. These tests are ignored during ordinary
//! cargo test because they require an isolated temporary PostgreSQL cluster.

use atago_admit::error::WorkerError;
use atago_admit::inbox::{claim_batch, mark_processed, MarkOutcome};
use atago_admit::pg_error::map_pg_error;
use atago_admit::session::{begin_worker_tx, WorkerSession};
use atago_admit::unique::{classify_unique_violation, UniqueViolationKind, CONSTRAINT_EVENT_PK};
use postgres::{Client, NoTls};
use std::collections::BTreeSet;
use std::sync::{mpsc, Arc, Barrier};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn worker_role_is_not_superuser_and_cannot_bypass_rls() -> Result<(), Box<dyn std::error::Error>> {
    let database_url = std::env::var("ATAGO_TEST_DATABASE_URL")?;
    let mut client = Client::connect(&database_url, NoTls)?;

    // The test connection starts as the temporary-cluster superuser.
    // All assertions below are made after switching to the worker role.
    client.batch_execute("SET ROLE atago_admit")?;

    let row = client.query_one(
        "SELECT current_user::text, session_user::text, \
                role.rolsuper, role.rolbypassrls \
         FROM pg_roles AS role \
         WHERE role.rolname = current_user",
        &[],
    )?;

    let current_user: String = row.try_get(0)?;
    let _session_user: String = row.try_get(1)?;
    let is_superuser: bool = row.try_get(2)?;
    let bypasses_rls: bool = row.try_get(3)?;

    assert_eq!(current_user, "atago_admit");
    assert!(!is_superuser, "worker role must not be superuser");
    assert!(!bypasses_rls, "worker role must not bypass RLS");

    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn append_only_ledger_primary_key_matches_worker_classifier(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut admin = connect_test_superuser()?;

    let row = admin.query_one(
        "SELECT conname::text, pg_get_constraintdef(oid) \
         FROM pg_constraint \
         WHERE conrelid = 'atago.append_only_ledger'::regclass \
           AND contype = 'p'",
        &[],
    )?;

    let constraint_name: String = row.try_get(0)?;
    let definition: String = row.try_get(1)?;

    assert_eq!(constraint_name, CONSTRAINT_EVENT_PK);
    assert_eq!(definition, "PRIMARY KEY (tenant_id, event_id)");
    assert_eq!(
        classify_unique_violation(&constraint_name),
        UniqueViolationKind::EventAlreadyStored
    );

    Ok(())
}

fn test_id(byte: u8) -> [u8; 16] {
    [byte; 16]
}

fn connect_test_superuser() -> Result<Client, Box<dyn std::error::Error>> {
    let url = std::env::var("ATAGO_TEST_DATABASE_URL")?;
    Ok(Client::connect(&url, NoTls)?)
}

fn connect_test_worker() -> Result<Client, Box<dyn std::error::Error>> {
    let mut client = connect_test_superuser()?;
    client.batch_execute("SET ROLE atago_admit")?;
    Ok(client)
}

fn seed_tenant(
    client: &mut Client,
    tenant_id: [u8; 16],
    name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let tenant_bytes: &[u8] = &tenant_id;

    client.execute(
        "INSERT INTO atago.tenants (tenant_id, name) \
         VALUES (encode($1::bytea, 'hex')::uuid, $2) \
         ON CONFLICT (tenant_id) DO NOTHING",
        &[&tenant_bytes, &name],
    )?;

    Ok(())
}

fn seed_session(
    client: &mut Client,
    session_id: [u8; 16],
    tenant_id: [u8; 16],
    expires_in_seconds: i32,
    revoked: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    seed_tenant(client, tenant_id, "Worker session test tenant")?;

    let session_bytes: &[u8] = &session_id;
    let tenant_bytes: &[u8] = &tenant_id;
    let device_id = test_id(session_id[0].wrapping_add(1));
    let actor_id = test_id(session_id[0].wrapping_add(2));
    let device_bytes: &[u8] = &device_id;
    let actor_bytes: &[u8] = &actor_id;

    client.execute(
        "INSERT INTO atago.sessions ( \
             session_id, tenant_id, device_id, actor_id, role_name, \
             expires_at, revoked_at \
         ) VALUES ( \
             encode($1::bytea, 'hex')::uuid, \
             encode($2::bytea, 'hex')::uuid, \
             encode($3::bytea, 'hex')::uuid, \
             encode($4::bytea, 'hex')::uuid, \
             'WORKER', \
             now() + ($5::integer * interval '1 second'), \
             CASE WHEN $6::boolean THEN now() ELSE NULL END \
         )",
        &[
            &session_bytes,
            &tenant_bytes,
            &device_bytes,
            &actor_bytes,
            &expires_in_seconds,
            &revoked,
        ],
    )?;

    Ok(())
}

fn assert_session_context_is_clear(client: &mut Client) -> Result<(), Box<dyn std::error::Error>> {
    let row = client.query_one("SELECT atago.current_tenant() IS NULL", &[])?;

    let is_clear: bool = row.try_get(0)?;
    assert!(is_clear, "session context leaked beyond its transaction");

    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn active_session_verifies_tenant_and_clears_local_context(
) -> Result<(), Box<dyn std::error::Error>> {
    let tenant_id = test_id(0x11);
    let session_id = test_id(0x21);

    {
        let mut admin = connect_test_superuser()?;
        seed_session(&mut admin, session_id, tenant_id, 3600, false)?;
    }

    let mut worker = connect_test_worker()?;

    let verified = begin_worker_tx(
        &mut worker,
        &WorkerSession {
            session_id,
            tenant_id,
        },
    )?;

    assert_eq!(verified.tenant_id(), tenant_id);
    verified.commit()?;

    assert_session_context_is_clear(&mut worker)?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn expired_session_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let tenant_id = test_id(0x12);
    let session_id = test_id(0x22);

    {
        let mut admin = connect_test_superuser()?;
        seed_session(&mut admin, session_id, tenant_id, -60, false)?;
    }

    let mut worker = connect_test_worker()?;
    let result = begin_worker_tx(
        &mut worker,
        &WorkerSession {
            session_id,
            tenant_id,
        },
    );

    assert_eq!(result.err(), Some(WorkerError::SessionNotActive));
    assert_session_context_is_clear(&mut worker)?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn revoked_session_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let tenant_id = test_id(0x13);
    let session_id = test_id(0x23);

    {
        let mut admin = connect_test_superuser()?;
        seed_session(&mut admin, session_id, tenant_id, 3600, true)?;
    }

    let mut worker = connect_test_worker()?;
    let result = begin_worker_tx(
        &mut worker,
        &WorkerSession {
            session_id,
            tenant_id,
        },
    );

    assert_eq!(result.err(), Some(WorkerError::SessionNotActive));
    assert_session_context_is_clear(&mut worker)?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn unknown_session_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let tenant_id = test_id(0x14);
    let session_id = test_id(0x24);

    {
        let mut admin = connect_test_superuser()?;
        seed_tenant(&mut admin, tenant_id, "Unknown session test tenant")?;
    }

    let mut worker = connect_test_worker()?;
    let result = begin_worker_tx(
        &mut worker,
        &WorkerSession {
            session_id,
            tenant_id,
        },
    );

    assert_eq!(result.err(), Some(WorkerError::SessionNotActive));
    assert_session_context_is_clear(&mut worker)?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn tenant_mismatch_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let actual_tenant = test_id(0x15);
    let expected_tenant = test_id(0x16);
    let session_id = test_id(0x25);

    {
        let mut admin = connect_test_superuser()?;
        seed_session(&mut admin, session_id, actual_tenant, 3600, false)?;
        seed_tenant(&mut admin, expected_tenant, "Expected tenant")?;
    }

    let mut worker = connect_test_worker()?;
    let result = begin_worker_tx(
        &mut worker,
        &WorkerSession {
            session_id,
            tenant_id: expected_tenant,
        },
    );

    assert_eq!(result.err(), Some(WorkerError::SessionTenantMismatch));
    assert_session_context_is_clear(&mut worker)?;
    Ok(())
}

fn worker_now_micros() -> Result<i64, Box<dyn std::error::Error>> {
    let duration = SystemTime::now().duration_since(UNIX_EPOCH)?;
    Ok(i64::try_from(duration.as_micros())?)
}

fn worker_event_id(prefix: u8, suffix: u16) -> [u8; 16] {
    u128::from_be_bytes([prefix; 16])
        .wrapping_add(u128::from(suffix))
        .to_be_bytes()
}

fn insert_worker_inbox_event(
    client: &mut Client,
    tenant_id: [u8; 16],
    event_id: [u8; 16],
    occurred_at_us: i64,
    received_at_us: i64,
) -> Result<(), Box<dyn std::error::Error>> {
    let tenant_bytes: &[u8] = &tenant_id;
    let event_bytes: &[u8] = &event_id;
    let device_id = test_id(tenant_id[0].wrapping_add(0x40));
    let device_bytes: &[u8] = &device_id;

    let prev_hash = vec![0x31_u8; 32];
    let payload = vec![0x42_u8, event_id[14], event_id[15]];
    let sig_ed25519 = vec![0x51_u8; 64];
    let sig_mldsa65 = vec![0x61_u8; 3309];
    let sig_actor_ed25519 = vec![0x71_u8; 64];

    client.execute(
        "INSERT INTO atago.sync_inbox ( \
             tenant_id, event_id, device_id, device_prev_hash, occurred_at_us, \
             payload, sig_ed25519, sig_mldsa65, sig_actor_ed25519, received_at \
         ) VALUES ( \
             encode($1::bytea, 'hex')::uuid, \
             encode($2::bytea, 'hex')::uuid, \
             encode($3::bytea, 'hex')::uuid, \
             $4, $5, $6, $7, $8, $9, \
             timestamptz 'epoch' + $10::bigint * interval '1 microsecond' \
         )",
        &[
            &tenant_bytes,
            &event_bytes,
            &device_bytes,
            &prev_hash,
            &occurred_at_us,
            &payload,
            &sig_ed25519,
            &sig_mldsa65,
            &sig_actor_ed25519,
            &received_at_us,
        ],
    )?;

    Ok(())
}

fn set_worker_claim_fixture(
    client: &mut Client,
    tenant_id: [u8; 16],
    event_id: [u8; 16],
    claimed_at_micros: i64,
    claimed_by: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let tenant_bytes: &[u8] = &tenant_id;
    let event_bytes: &[u8] = &event_id;

    let updated = client.execute(
        "UPDATE atago.sync_inbox \
         SET claimed_at = timestamptz 'epoch' \
                           + $1::bigint * interval '1 microsecond', \
             claimed_by = $2 \
         WHERE tenant_id = encode($3::bytea, 'hex')::uuid \
           AND event_id = encode($4::bytea, 'hex')::uuid",
        &[&claimed_at_micros, &claimed_by, &tenant_bytes, &event_bytes],
    )?;

    assert_eq!(updated, 1);
    Ok(())
}

fn assert_worker_claim_metadata(
    client: &mut Client,
    tenant_id: [u8; 16],
    event_id: [u8; 16],
    expected_worker: &str,
    expected_claimed_at: i64,
) -> Result<(), Box<dyn std::error::Error>> {
    let tenant_bytes: &[u8] = &tenant_id;
    let event_bytes: &[u8] = &event_id;

    let row = client.query_one(
        "SELECT claimed_by, \
                claimed_at = timestamptz 'epoch' \
                             + $1::bigint * interval '1 microsecond' \
         FROM atago.sync_inbox \
         WHERE tenant_id = encode($2::bytea, 'hex')::uuid \
           AND event_id = encode($3::bytea, 'hex')::uuid",
        &[&expected_claimed_at, &tenant_bytes, &event_bytes],
    )?;

    let actual_worker: String = row.try_get(0)?;
    let exact_time: bool = row.try_get(1)?;

    assert_eq!(actual_worker, expected_worker);
    assert!(
        exact_time,
        "claimed_at is not the exact expected microsecond"
    );

    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn claim_batch_returns_32_then_8_then_empty() -> Result<(), Box<dyn std::error::Error>> {
    let tenant_id = test_id(0x51);
    let session_id = test_id(0x61);
    let base_received = 1_700_000_000_000_000_i64;

    {
        let mut admin = connect_test_superuser()?;
        seed_session(&mut admin, session_id, tenant_id, 3600, false)?;

        for index in 0_u16..40 {
            let timestamp = base_received + i64::from(index);
            insert_worker_inbox_event_for_device(
                &mut admin,
                tenant_id,
                worker_event_id(0xd8, index),
                worker_event_id(0x81, index),
                timestamp,
            )?;
        }
    }

    let session = WorkerSession {
        session_id,
        tenant_id,
    };
    let now = worker_now_micros()?;
    let stale_before = now - 120_000_000;
    let mut worker = connect_test_worker()?;

    let mut tx = begin_worker_tx(&mut worker, &session)?;
    let first = claim_batch(&mut tx, "worker-batch", now, stale_before)?;
    assert_eq!(first.len(), 32);
    assert!(first.iter().all(|row| row.tenant_id == tenant_id));
    assert!(first.iter().all(|row| row.payload.len() == 3));
    assert!(first.iter().all(|row| row.prev_hash.len() == 32));
    assert!(first.iter().all(|row| row.sig_ed25519.len() == 64));
    assert!(first.iter().all(|row| row.sig_mldsa65.len() == 3309));
    assert!(first.iter().all(|row| row.sig_actor_ed25519.len() == 64));
    assert!(first.iter().all(|row| row.approver_actor_id.is_none()));
    assert!(first.iter().all(|row| row.sig_approver_ed25519.is_none()));

    let first_ids: BTreeSet<[u8; 16]> = first.iter().map(|row| row.event_id).collect();
    assert_eq!(first_ids.len(), 32);
    tx.commit()?;

    let mut tx = begin_worker_tx(&mut worker, &session)?;
    let second = claim_batch(&mut tx, "worker-batch", now, stale_before)?;
    assert_eq!(second.len(), 8);

    let second_ids: BTreeSet<[u8; 16]> = second.iter().map(|row| row.event_id).collect();
    assert_eq!(second_ids.len(), 8);
    assert!(first_ids.is_disjoint(&second_ids));
    tx.commit()?;

    let mut tx = begin_worker_tx(&mut worker, &session)?;
    let third = claim_batch(&mut tx, "worker-batch", now, stale_before)?;
    assert!(third.is_empty());
    tx.commit()?;

    assert_eq!(first_ids.union(&second_ids).count(), 40);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn claim_batch_only_returns_active_tenant_rows() -> Result<(), Box<dyn std::error::Error>> {
    let tenant_a = test_id(0x52);
    let tenant_b = test_id(0x53);
    let session_b = test_id(0x63);
    let event_a = worker_event_id(0x82, 1);
    let event_b = worker_event_id(0x83, 2);
    let now = worker_now_micros()?;
    let stale_before = now - 120_000_000;

    {
        let mut admin = connect_test_superuser()?;
        seed_tenant(&mut admin, tenant_a, "Inbox tenant A")?;
        seed_session(&mut admin, session_b, tenant_b, 3600, false)?;

        insert_worker_inbox_event(
            &mut admin,
            tenant_a,
            event_a,
            1_700_000_000_000_001,
            1_700_000_000_000_001,
        )?;
        insert_worker_inbox_event(
            &mut admin,
            tenant_b,
            event_b,
            1_700_000_000_000_002,
            1_700_000_000_000_002,
        )?;

        set_worker_claim_fixture(&mut admin, tenant_a, event_a, stale_before - 1, "worker-a")?;
    }

    let session = WorkerSession {
        session_id: session_b,
        tenant_id: tenant_b,
    };
    let mut worker = connect_test_worker()?;

    let mut tx = begin_worker_tx(&mut worker, &session)?;
    let rows = claim_batch(&mut tx, "worker-tenant-b", now, stale_before)?;

    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].tenant_id, tenant_b);
    assert_eq!(rows[0].event_id, event_b);
    tx.commit()?;

    let mut admin = connect_test_superuser()?;
    assert_worker_claim_metadata(&mut admin, tenant_a, event_a, "worker-a", stale_before - 1)?;

    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn claim_batch_respects_strict_stale_cutoff_and_reclaims_owner(
) -> Result<(), Box<dyn std::error::Error>> {
    let tenant_id = test_id(0x54);
    let session_id = test_id(0x64);
    let equal_event = worker_event_id(0x84, 1);
    let future_event = worker_event_id(0x84, 2);
    let stale_event = worker_event_id(0x84, 3);
    let cutoff = worker_now_micros()?;
    let claimed_at = cutoff + 10;

    {
        let mut admin = connect_test_superuser()?;
        seed_session(&mut admin, session_id, tenant_id, 3600, false)?;

        for (index, event_id) in [equal_event, future_event, stale_event]
            .into_iter()
            .enumerate()
        {
            let received = 1_700_000_000_000_010_i64 + index as i64;
            let device_id = test_id(0xa0_u8.wrapping_add(index as u8));
            insert_worker_inbox_event_for_device(
                &mut admin, tenant_id, device_id, event_id, received,
            )?;
        }

        set_worker_claim_fixture(&mut admin, tenant_id, equal_event, cutoff, "old-worker")?;
        set_worker_claim_fixture(
            &mut admin,
            tenant_id,
            future_event,
            cutoff + 1,
            "old-worker",
        )?;
        set_worker_claim_fixture(&mut admin, tenant_id, stale_event, cutoff - 1, "old-worker")?;
    }

    let session = WorkerSession {
        session_id,
        tenant_id,
    };
    let mut worker = connect_test_worker()?;

    let mut tx = begin_worker_tx(&mut worker, &session)?;
    let rows = claim_batch(&mut tx, "worker-reclaim", claimed_at, cutoff)?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].event_id, stale_event);
    tx.commit()?;

    let mut admin = connect_test_superuser()?;
    assert_worker_claim_metadata(
        &mut admin,
        tenant_id,
        stale_event,
        "worker-reclaim",
        claimed_at,
    )?;
    assert_worker_claim_metadata(&mut admin, tenant_id, equal_event, "old-worker", cutoff)?;
    assert_worker_claim_metadata(
        &mut admin,
        tenant_id,
        future_event,
        "old-worker",
        cutoff + 1,
    )?;

    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn claim_batch_rejects_empty_and_whitespace_worker_ids() -> Result<(), Box<dyn std::error::Error>> {
    let tenant_id = test_id(0x55);
    let session_id = test_id(0x65);

    {
        let mut admin = connect_test_superuser()?;
        seed_session(&mut admin, session_id, tenant_id, 3600, false)?;
    }

    let session = WorkerSession {
        session_id,
        tenant_id,
    };
    let now = worker_now_micros()?;
    let mut worker = connect_test_worker()?;
    let mut tx = begin_worker_tx(&mut worker, &session)?;

    assert_eq!(
        claim_batch(&mut tx, "", now, now - 120_000_000),
        Err(WorkerError::InvalidWorkerId),
    );
    assert_eq!(
        claim_batch(&mut tx, "   ", now, now - 120_000_000),
        Err(WorkerError::InvalidWorkerId),
    );

    tx.rollback()?;
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn claim_batch_returns_empty_for_empty_inbox() -> Result<(), Box<dyn std::error::Error>> {
    let tenant_id = test_id(0x56);
    let session_id = test_id(0x66);

    {
        let mut admin = connect_test_superuser()?;
        seed_session(&mut admin, session_id, tenant_id, 3600, false)?;
    }

    let session = WorkerSession {
        session_id,
        tenant_id,
    };
    let now = worker_now_micros()?;
    let mut worker = connect_test_worker()?;

    let mut tx = begin_worker_tx(&mut worker, &session)?;
    let rows = claim_batch(&mut tx, "worker-empty", now, now - 120_000_000)?;
    assert!(rows.is_empty());
    tx.commit()?;

    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn claim_batch_is_fifo_by_received_at() -> Result<(), Box<dyn std::error::Error>> {
    let tenant_id = test_id(0x57);
    let session_id = test_id(0x67);
    let base_received = 1_700_000_000_000_100_i64;

    {
        let mut admin = connect_test_superuser()?;
        seed_session(&mut admin, session_id, tenant_id, 3600, false)?;

        for index in 0_u16..35 {
            let received = base_received + i64::from(index);
            insert_worker_inbox_event_for_device(
                &mut admin,
                tenant_id,
                worker_event_id(0xd7, index),
                worker_event_id(0x87, index),
                received,
            )?;
        }
    }

    let session = WorkerSession {
        session_id,
        tenant_id,
    };
    let now = worker_now_micros()?;
    let stale_before = now - 120_000_000;
    let mut worker = connect_test_worker()?;

    let mut tx = begin_worker_tx(&mut worker, &session)?;
    let first = claim_batch(&mut tx, "worker-fifo", now, stale_before)?;
    let expected_first: Vec<[u8; 16]> = (0_u16..32)
        .map(|index| worker_event_id(0x87, index))
        .collect();
    let actual_first: Vec<[u8; 16]> = first.iter().map(|row| row.event_id).collect();

    assert_eq!(actual_first, expected_first);
    tx.commit()?;

    let mut tx = begin_worker_tx(&mut worker, &session)?;
    let second = claim_batch(&mut tx, "worker-fifo", now, stale_before)?;
    let expected_second: Vec<[u8; 16]> = (32_u16..35)
        .map(|index| worker_event_id(0x87, index))
        .collect();
    let actual_second: Vec<[u8; 16]> = second.iter().map(|row| row.event_id).collect();

    assert_eq!(actual_second, expected_second);
    tx.commit()?;

    Ok(())
}

struct ConcurrentClaimWorker {
    database_url: String,
    session: WorkerSession,
    worker_id: &'static str,
    start_barrier: Arc<Barrier>,
    result_sender: mpsc::Sender<Result<Vec<[u8; 16]>, String>>,
    release_receiver: mpsc::Receiver<()>,
    claimed_at_micros: i64,
    stale_before_micros: i64,
}

fn spawn_concurrent_claim_worker(
    worker: ConcurrentClaimWorker,
) -> std::thread::JoinHandle<Result<(), String>> {
    std::thread::spawn(move || {
        let ConcurrentClaimWorker {
            database_url,
            session,
            worker_id,
            start_barrier,
            result_sender,
            release_receiver,
            claimed_at_micros,
            stale_before_micros,
        } = worker;
        let client_result = Client::connect(&database_url, NoTls)
            .and_then(|mut client| {
                client.batch_execute("SET ROLE atago_admit")?;
                Ok(client)
            })
            .map_err(|error| error.to_string());

        // Both workers are ready before either starts claiming.
        start_barrier.wait();

        let mut client = match client_result {
            Ok(client) => client,
            Err(error) => {
                let _ = result_sender.send(Err(error.clone()));
                let _ = release_receiver.recv();
                return Err(error);
            }
        };

        let mut tx = match begin_worker_tx(&mut client, &session) {
            Ok(tx) => tx,
            Err(error) => {
                let message = error.to_string();
                let _ = result_sender.send(Err(message.clone()));
                let _ = release_receiver.recv();
                return Err(message);
            }
        };

        let rows = match claim_batch(&mut tx, worker_id, claimed_at_micros, stale_before_micros) {
            Ok(rows) => rows,
            Err(error) => {
                let message = error.to_string();
                let _ = tx.rollback();
                let _ = result_sender.send(Err(message.clone()));
                let _ = release_receiver.recv();
                return Err(message);
            }
        };

        let ids: Vec<[u8; 16]> = rows.into_iter().map(|row| row.event_id).collect();

        if result_sender.send(Ok(ids)).is_err() {
            let _ = tx.rollback();
            return Err("main test receiver disconnected".to_owned());
        }

        // Keep row locks until both workers have completed their claim.
        release_receiver.recv().map_err(|error| error.to_string())?;

        tx.commit().map_err(|error| error.to_string())?;
        Ok(())
    })
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn concurrent_workers_claim_disjoint_rows_with_skip_locked(
) -> Result<(), Box<dyn std::error::Error>> {
    let tenant_id = test_id(0x58);
    let session_a = test_id(0x68);
    let session_b = test_id(0x69);
    let base_received = 1_700_000_000_000_200_i64;

    {
        let mut admin = connect_test_superuser()?;
        seed_session(&mut admin, session_a, tenant_id, 3600, false)?;
        seed_session(&mut admin, session_b, tenant_id, 3600, false)?;

        for index in 0_u16..40 {
            let received = base_received + i64::from(index);
            insert_worker_inbox_event(
                &mut admin,
                tenant_id,
                worker_event_id(0x88, index),
                received,
                received,
            )?;
        }
    }

    let database_url = std::env::var("ATAGO_TEST_DATABASE_URL")?;
    let now = worker_now_micros()?;
    let stale_before = now - 120_000_000;

    let start_barrier = Arc::new(Barrier::new(3));
    let (result_sender, result_receiver) = mpsc::channel::<Result<Vec<[u8; 16]>, String>>();
    let (release_a_sender, release_a_receiver) = mpsc::channel::<()>();
    let (release_b_sender, release_b_receiver) = mpsc::channel::<()>();

    let worker_a = spawn_concurrent_claim_worker(ConcurrentClaimWorker {
        database_url: database_url.clone(),
        session: WorkerSession {
            session_id: session_a,
            tenant_id,
        },
        worker_id: "concurrent-worker-a",
        start_barrier: Arc::clone(&start_barrier),
        result_sender: result_sender.clone(),
        release_receiver: release_a_receiver,
        claimed_at_micros: now,
        stale_before_micros: stale_before,
    });

    let worker_b = spawn_concurrent_claim_worker(ConcurrentClaimWorker {
        database_url,
        session: WorkerSession {
            session_id: session_b,
            tenant_id,
        },
        worker_id: "concurrent-worker-b",
        start_barrier: Arc::clone(&start_barrier),
        result_sender,
        release_receiver: release_b_receiver,
        claimed_at_micros: now,
        stale_before_micros: stale_before,
    });

    // Release both workers together after both connections are ready.
    start_barrier.wait();

    let result_a = result_receiver.recv_timeout(Duration::from_secs(20))?;
    let result_b = result_receiver.recv_timeout(Duration::from_secs(20))?;

    // Let both transactions commit only after both claims have completed.
    release_a_sender.send(())?;
    release_b_sender.send(())?;

    worker_a
        .join()
        .map_err(|_| std::io::Error::other("worker A thread panicked"))?
        .map_err(std::io::Error::other)?;

    worker_b
        .join()
        .map_err(|_| std::io::Error::other("worker B thread panicked"))?
        .map_err(std::io::Error::other)?;

    let ids_a = result_a.map_err(std::io::Error::other)?;
    let ids_b = result_b.map_err(std::io::Error::other)?;

    let set_a: BTreeSet<[u8; 16]> = ids_a.iter().copied().collect();
    let set_b: BTreeSet<[u8; 16]> = ids_b.iter().copied().collect();

    assert_eq!(set_a.len(), ids_a.len(), "worker A returned duplicate IDs");
    assert_eq!(set_b.len(), ids_b.len(), "worker B returned duplicate IDs");
    assert!(
        set_a.is_disjoint(&set_b),
        "workers claimed overlapping rows"
    );

    // Each invocation is capped at 32. Concurrent row locking may
    // interleave, so the distribution between workers is nondeterministic.
    assert!(ids_a.len() <= 32, "worker A exceeded the batch limit");
    assert!(ids_b.len() <= 32, "worker B exceeded the batch limit");
    assert_eq!(ids_a.len() + ids_b.len(), 40);

    let combined: BTreeSet<[u8; 16]> = set_a.union(&set_b).copied().collect();
    assert_eq!(combined.len(), 40);

    // All 40 rows are now claimed and none is stale.
    let mut followup_worker = connect_test_worker()?;
    let mut tx = begin_worker_tx(
        &mut followup_worker,
        &WorkerSession {
            session_id: session_a,
            tenant_id,
        },
    )?;

    let remaining = claim_batch(&mut tx, "concurrent-followup", now + 1, stale_before)?;

    assert!(remaining.is_empty());
    tx.commit()?;

    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn processed_event_is_excluded_from_future_reclaims() -> Result<(), Box<dyn std::error::Error>> {
    let tenant_id = test_id(0x59);
    let session_id = test_id(0x6a);
    let event_id = worker_event_id(0x89, 1);

    {
        let mut admin = connect_test_superuser()?;
        seed_session(&mut admin, session_id, tenant_id, 3600, false)?;
        insert_worker_inbox_event(
            &mut admin,
            tenant_id,
            event_id,
            1_700_000_000_000_301,
            1_700_000_000_000_301,
        )?;
    }

    let session = WorkerSession {
        session_id,
        tenant_id,
    };
    let claimed_at = worker_now_micros()?;
    let initial_stale_before = claimed_at - 120_000_000;
    let processed_at = claimed_at + 1;
    let mut worker = connect_test_worker()?;

    let mut tx = begin_worker_tx(&mut worker, &session)?;
    let rows = claim_batch(&mut tx, "worker-complete", claimed_at, initial_stale_before)?;

    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].event_id, event_id);

    assert_eq!(
        mark_processed(&mut tx, &event_id, "worker-complete", processed_at)?,
        MarkOutcome::Marked,
    );

    assert_eq!(
        mark_processed(&mut tx, &event_id, "worker-complete", processed_at + 1)?,
        MarkOutcome::NotUpdated,
    );

    tx.commit()?;

    // Move the reclaim cutoff beyond the original claimed_at. If processed_at
    // were ignored, this row would now qualify as stale.
    let future_now = claimed_at + 300_000_000;
    let future_stale_before = future_now - 120_000_000;

    let mut tx = begin_worker_tx(&mut worker, &session)?;
    let rows = claim_batch(
        &mut tx,
        "worker-after-complete",
        future_now,
        future_stale_before,
    )?;

    assert!(rows.is_empty(), "processed event was claimed again");
    tx.commit()?;

    let mut admin = connect_test_superuser()?;
    let tenant_bytes: &[u8] = &tenant_id;
    let event_bytes: &[u8] = &event_id;

    let row = admin.query_one(
        "SELECT processed_at IS NOT NULL, \
                claimed_by = 'worker-complete' \
         FROM atago.sync_inbox \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
           AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&tenant_bytes, &event_bytes],
    )?;

    let is_processed: bool = row.try_get(0)?;
    let owner_unchanged: bool = row.try_get(1)?;

    assert!(is_processed);
    assert!(owner_unchanged);

    Ok(())
}

fn assert_permission_denied(error: &postgres::Error) -> Result<(), Box<dyn std::error::Error>> {
    let sqlstate = error.as_db_error().map(|db_error| db_error.code().code());

    if sqlstate != Some("42501") {
        return Err(format!("Expected SQLSTATE 42501, received {:?}", sqlstate).into());
    }

    assert_eq!(map_pg_error(error), WorkerError::DatabasePermissionDenied);

    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn mark_processed_requires_current_claim_owner() -> Result<(), Box<dyn std::error::Error>> {
    let tenant_a = test_id(0x5a);
    let tenant_b = test_id(0x5b);
    let session_a = test_id(0x6b);
    let session_b = test_id(0x6c);

    let event_owned = worker_event_id(0x8a, 1);
    let event_unclaimed = worker_event_id(0x8a, 2);

    let claimed_at = worker_now_micros()?;
    let processed_at = claimed_at + 10;

    {
        let mut admin = connect_test_superuser()?;

        seed_session(&mut admin, session_a, tenant_a, 3600, false)?;
        seed_session(&mut admin, session_b, tenant_b, 3600, false)?;

        insert_worker_inbox_event(
            &mut admin,
            tenant_a,
            event_owned,
            1_700_000_000_000_401,
            1_700_000_000_000_401,
        )?;

        insert_worker_inbox_event(
            &mut admin,
            tenant_a,
            event_unclaimed,
            1_700_000_000_000_402,
            1_700_000_000_000_402,
        )?;

        set_worker_claim_fixture(
            &mut admin,
            tenant_a,
            event_owned,
            claimed_at,
            "actual-owner",
        )?;
    }

    let mut worker_a = connect_test_worker()?;
    let session = WorkerSession {
        session_id: session_a,
        tenant_id: tenant_a,
    };

    let mut tx = begin_worker_tx(&mut worker_a, &session)?;

    assert_eq!(
        mark_processed(&mut tx, &event_owned, "different-worker", processed_at)?,
        MarkOutcome::NotUpdated,
    );

    assert_eq!(
        mark_processed(&mut tx, &event_unclaimed, "actual-owner", processed_at)?,
        MarkOutcome::NotUpdated,
    );

    assert_eq!(
        mark_processed(&mut tx, &event_owned, "actual-owner", processed_at)?,
        MarkOutcome::Marked,
    );

    tx.commit()?;

    // Tenant B cannot mark Tenant A's event even when it knows its event ID.
    let mut worker_b = connect_test_worker()?;
    let session_b_context = WorkerSession {
        session_id: session_b,
        tenant_id: tenant_b,
    };

    let mut tx = begin_worker_tx(&mut worker_b, &session_b_context)?;

    assert_eq!(
        mark_processed(&mut tx, &event_owned, "actual-owner", processed_at + 1)?,
        MarkOutcome::NotUpdated,
    );

    tx.commit()?;

    let mut admin = connect_test_superuser()?;
    let tenant_bytes: &[u8] = &tenant_a;
    let event_bytes: &[u8] = &event_owned;

    let row = admin.query_one(
        "SELECT processed_at IS NOT NULL, claimed_by \
         FROM atago.sync_inbox \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
           AND event_id = encode($2::bytea, 'hex')::uuid",
        &[&tenant_bytes, &event_bytes],
    )?;

    let processed: bool = row.try_get(0)?;
    let owner: String = row.try_get(1)?;

    assert!(processed);
    assert_eq!(owner, "actual-owner");

    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn worker_cannot_mutate_immutable_inbox_or_read_sessions() -> Result<(), Box<dyn std::error::Error>>
{
    let mut worker = connect_test_worker()?;

    let denied_operations = [
        (
            "INSERT sync_inbox",
            "INSERT INTO atago.sync_inbox \
             SELECT * FROM atago.sync_inbox WHERE false",
        ),
        (
            "DELETE sync_inbox",
            "DELETE FROM atago.sync_inbox WHERE false",
        ),
        (
            "UPDATE sync_inbox.payload",
            "UPDATE atago.sync_inbox SET payload = payload WHERE false",
        ),
        (
            "UPDATE sync_inbox.event_id",
            "UPDATE atago.sync_inbox SET event_id = event_id WHERE false",
        ),
    ];

    for (operation, sql) in denied_operations {
        let error = match worker.execute(sql, &[]) {
            Ok(_) => {
                return Err(format!(
                    "Forbidden worker operation unexpectedly succeeded: {operation}"
                )
                .into());
            }
            Err(error) => error,
        };

        assert_permission_denied(&error)?;
    }

    let error = match worker.query("SELECT session_id FROM atago.sessions LIMIT 0", &[]) {
        Ok(_) => {
            return Err("atago_admit unexpectedly read atago.sessions directly".into());
        }
        Err(error) => error,
    };

    assert_permission_denied(&error)?;

    Ok(())
}

// ---- ADR-0085 D2b (B): per-device claim gate -------------------------------------------

fn insert_worker_inbox_event_for_device(
    client: &mut Client,
    tenant_id: [u8; 16],
    device_id: [u8; 16],
    event_id: [u8; 16],
    received_at_us: i64,
) -> Result<(), Box<dyn std::error::Error>> {
    let tenant_bytes: &[u8] = &tenant_id;
    let event_bytes: &[u8] = &event_id;
    let device_bytes: &[u8] = &device_id;
    let prev_hash = vec![0x31_u8; 32];
    let payload = vec![0x42_u8, event_id[14], event_id[15]];
    let sig_ed25519 = vec![0x51_u8; 64];
    let sig_mldsa65 = vec![0x61_u8; atago_core::constants::MLDSA65_SIG_LEN];
    let sig_actor_ed25519 = vec![0x71_u8; 64];

    client.execute(
        "INSERT INTO atago.sync_inbox ( \
             tenant_id, event_id, device_id, device_prev_hash, occurred_at_us, \
             payload, sig_ed25519, sig_mldsa65, sig_actor_ed25519, received_at \
         ) VALUES ( \
             encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, \
             encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7, $8, $9, \
             timestamptz 'epoch' + $5::bigint * interval '1 microsecond' \
         )",
        &[
            &tenant_bytes,
            &event_bytes,
            &device_bytes,
            &prev_hash,
            &received_at_us,
            &payload,
            &sig_ed25519,
            &sig_mldsa65,
            &sig_actor_ed25519,
        ],
    )?;
    Ok(())
}

type ClaimTwoRowsResult = Result<(Vec<[u8; 16]>, [u8; 16], [u8; 16]), Box<dyn std::error::Error>>;

/// Two rows, same device: E1 (earlier) and E3 (later). `e1_claim` sets E1's claim
/// (micros, None = never claimed). Returns the ids claimed by one `claim_batch` call.
fn claim_two_rows_same_or_other_device(
    tenant_byte: u8,
    session_byte: u8,
    event_prefix: u8,
    e1_device: [u8; 16],
    e3_device: [u8; 16],
    e1_claim_age_micros: Option<i64>,
) -> ClaimTwoRowsResult {
    let tenant_id = test_id(tenant_byte);
    let session_id = test_id(session_byte);
    let e1 = worker_event_id(event_prefix, 1);
    let e3 = worker_event_id(event_prefix, 3);
    let base = 1_700_000_000_000_900_i64;
    let now = worker_now_micros()?;
    let stale_before = now - 120_000_000;

    {
        let mut admin = connect_test_superuser()?;
        seed_session(&mut admin, session_id, tenant_id, 3600, false)?;
        insert_worker_inbox_event_for_device(&mut admin, tenant_id, e1_device, e1, base)?;
        insert_worker_inbox_event_for_device(&mut admin, tenant_id, e3_device, e3, base + 1)?;
        if let Some(age) = e1_claim_age_micros {
            set_worker_claim_fixture(&mut admin, tenant_id, e1, now - age, "old-worker")?;
        }
    }

    let mut worker = connect_test_worker()?;
    let session = WorkerSession {
        session_id,
        tenant_id,
    };
    let mut tx = begin_worker_tx(&mut worker, &session)?;
    let rows = claim_batch(&mut tx, "worker-gate", now, stale_before)?;
    let ids = rows.iter().map(|row| row.event_id).collect();
    tx.commit()?;
    Ok((ids, e1, e3))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn claim_skips_row_behind_fresh_claim_of_same_device() -> Result<(), Box<dyn std::error::Error>> {
    // E1 claimed 1 s ago (fresh, unprocessed). E3 of the same device must wait.
    let device = test_id(0xd1);
    let (ids, _e1, _e3) =
        claim_two_rows_same_or_other_device(0xe1, 0xf1, 0xc1, device, device, Some(1_000_000))?;
    assert!(
        ids.is_empty(),
        "E3 jumped over a fresh unfinished E1: {ids:?}"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn claim_orders_stale_row_before_later_row_of_same_device() -> Result<(), Box<dyn std::error::Error>>
{
    // E1 has a stale claim (200 s ago), E3 never claimed. E1 must come first.
    let device = test_id(0xd2);
    let (ids, e1, e3) =
        claim_two_rows_same_or_other_device(0xe2, 0xf2, 0xc2, device, device, Some(200_000_000))?;
    assert_eq!(ids, vec![e1, e3]);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn claim_other_device_not_blocked_by_fresh_claim() -> Result<(), Box<dyn std::error::Error>> {
    // Same shape as the first test, but E3 belongs to another device: it must be claimed.
    let (ids, _e1, e3) = claim_two_rows_same_or_other_device(
        0xe3,
        0xf3,
        0xc3,
        test_id(0xd3),
        test_id(0xd4),
        Some(1_000_000),
    )?;
    assert_eq!(ids, vec![e3]);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn claim_processed_earlier_row_does_not_block_same_device() -> Result<(), Box<dyn std::error::Error>>
{
    // E1 is processed and its claim is still fresh. It must not hold E3 back.
    let tenant_id = test_id(0xe4);
    let session_id = test_id(0xf4);
    let device = test_id(0xd5);
    let e1 = worker_event_id(0xc4, 1);
    let e3 = worker_event_id(0xc4, 3);
    let base = 1_700_000_000_000_900_i64;
    let now = worker_now_micros()?;

    {
        let mut admin = connect_test_superuser()?;
        seed_session(&mut admin, session_id, tenant_id, 3600, false)?;
        insert_worker_inbox_event_for_device(&mut admin, tenant_id, device, e1, base)?;
        insert_worker_inbox_event_for_device(&mut admin, tenant_id, device, e3, base + 1)?;
        set_worker_claim_fixture(&mut admin, tenant_id, e1, now - 1_000_000, "old-worker")?;
        let tenant_bytes: &[u8] = &tenant_id;
        let e1_bytes: &[u8] = &e1;
        let updated = admin.execute(
            "UPDATE atago.sync_inbox SET processed_at = now() \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
               AND event_id = encode($2::bytea, 'hex')::uuid",
            &[&tenant_bytes, &e1_bytes],
        )?;
        assert_eq!(updated, 1);
    }

    let mut worker = connect_test_worker()?;
    let session = WorkerSession {
        session_id,
        tenant_id,
    };
    let mut tx = begin_worker_tx(&mut worker, &session)?;
    let rows = claim_batch(&mut tx, "worker-gate", now, now - 120_000_000)?;
    let ids: Vec<[u8; 16]> = rows.iter().map(|row| row.event_id).collect();
    tx.commit()?;
    assert_eq!(ids, vec![e3]);
    Ok(())
}
