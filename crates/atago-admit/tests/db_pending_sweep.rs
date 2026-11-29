//! Database tests for the pending attempt mark (ADR-0087, migration 0012): only the
//! `note_pending_attempt` procedure may write `last_attempt_at_us`; direct UPDATE, other
//! tenants, and roles without EXECUTE are refused. Run through scripts/test_db_worker.sh.

mod common;

use atago_admit::process::apply_event_with_retry;
use atago_admit::session::WorkerSession;
use atago_core::decision::Decision;
use atago_core::ids::EventId;
use atago_core::journal_rows::JournalRow;
use common::{
    connect_superuser, connect_worker, count_rows, id, inbox_row, new_head, seed_fixture,
    tenant_id, TestSigner, KIND_EVENT,
};
use postgres::Client;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SQLSTATE_PERMISSION_DENIED: &str = "42501";

/// Parks one reversal as PENDING_CAUSAL through the real procedure. Returns its event id.
fn park(
    admin: &mut Client,
    t: u8,
) -> Result<(WorkerSession, [u8; 16]), Box<dyn std::error::Error>> {
    let session = seed_fixture(admin, t)?;
    let mut worker = connect_worker()?;
    let inbox = inbox_row(t, 1);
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
    apply_event_with_retry(&mut worker, &session, &event, &TestSigner::new())
        .map_err(|e| format!("parking failed: {e:?}"))?;
    assert_eq!(count_rows(admin, "pending_causal_events", t)?, 1);
    Ok((session, inbox.event_id))
}

/// Runs `statement` (with $1 = tenant, $2 = event, $3 = attempt time) in one transaction as
/// `role`, with `session` as the current session. The transaction is dropped on error.
fn run_as(
    admin: &mut Client,
    role: &str,
    session: &WorkerSession,
    statement: &str,
    target: ([u8; 16], [u8; 16]),
    at: i64,
) -> Result<(), postgres::Error> {
    let mut tx = admin.transaction()?;
    tx.batch_execute(&format!("SET LOCAL ROLE {role}"))?;
    let sid: &[u8] = &session.session_id;
    tx.execute(
        "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex')::uuid::text, true)",
        &[&sid],
    )?;
    let (tenant, event): (&[u8], &[u8]) = (&target.0, &target.1);
    tx.execute(statement, &[&tenant, &event, &at])?;
    tx.commit()
}

const CALL: &str = "SELECT atago.note_pending_attempt(\
    encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3::bigint)";
const DIRECT: &str = "UPDATE atago.pending_causal_events SET last_attempt_at_us = $3::bigint \
    WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND event_id = encode($2::bytea, 'hex')::uuid";

fn stored_mark(admin: &mut Client, t: u8) -> Result<Option<i64>, Box<dyn std::error::Error>> {
    let tenant = tenant_id(t);
    let tb: &[u8] = &tenant;
    let row = admin.query_one(
        "SELECT last_attempt_at_us FROM atago.pending_causal_events \
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
        &[&tb],
    )?;
    Ok(row.try_get(0)?)
}

fn code_of(result: Result<(), postgres::Error>) -> Option<String> {
    result
        .err()
        .and_then(|e| e.code().map(|c| c.code().to_owned()))
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn a_new_pending_has_no_attempt_mark() -> TestResult {
    let mut admin = connect_superuser()?;
    park(&mut admin, 0x91)?;
    assert_eq!(stored_mark(&mut admin, 0x91)?, None);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn the_procedure_records_the_attempt_time() -> TestResult {
    let mut admin = connect_superuser()?;
    let (session, event) = park(&mut admin, 0x92)?;
    let target = (tenant_id(0x92), event);
    run_as(&mut admin, "atago_admit", &session, CALL, target, 5_000)?;
    assert_eq!(stored_mark(&mut admin, 0x92)?, Some(5_000));
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn the_mark_never_moves_backwards_but_moves_forward() -> TestResult {
    let mut admin = connect_superuser()?;
    let (session, event) = park(&mut admin, 0x93)?;
    let target = (tenant_id(0x93), event);
    run_as(&mut admin, "atago_admit", &session, CALL, target, 9_000)?;
    run_as(&mut admin, "atago_admit", &session, CALL, target, 4_000)?;
    assert_eq!(stored_mark(&mut admin, 0x93)?, Some(9_000));
    run_as(&mut admin, "atago_admit", &session, CALL, target, 12_000)?;
    assert_eq!(stored_mark(&mut admin, 0x93)?, Some(12_000));
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn a_direct_update_by_the_worker_role_is_refused() -> TestResult {
    let mut admin = connect_superuser()?;
    let (session, event) = park(&mut admin, 0x94)?;
    let target = (tenant_id(0x94), event);
    let result = run_as(&mut admin, "atago_admit", &session, DIRECT, target, 1);
    assert_eq!(code_of(result).as_deref(), Some(SQLSTATE_PERMISSION_DENIED));
    assert_eq!(stored_mark(&mut admin, 0x94)?, None);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn a_role_without_execute_cannot_call_the_procedure() -> TestResult {
    let mut admin = connect_superuser()?;
    let (session, event) = park(&mut admin, 0xC5)?;
    let target = (tenant_id(0xC5), event);
    let result = run_as(&mut admin, "atago_api_user", &session, CALL, target, 1);
    assert_eq!(code_of(result).as_deref(), Some(SQLSTATE_PERMISSION_DENIED));
    assert_eq!(stored_mark(&mut admin, 0xC5)?, None);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn another_tenant_session_cannot_mark_this_pending() -> TestResult {
    let mut admin = connect_superuser()?;
    let (_owner_session, event) = park(&mut admin, 0xC6)?;
    let other_session = seed_fixture(&mut admin, 0xC7)?;
    let target = (tenant_id(0xC6), event);
    let result = run_as(&mut admin, "atago_admit", &other_session, CALL, target, 1);
    assert_eq!(code_of(result).as_deref(), Some(common::SQLSTATE_RAISE));
    assert_eq!(stored_mark(&mut admin, 0xC6)?, None);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_worker.sh"]
fn a_negative_time_is_refused_and_a_missing_row_is_not_an_error() -> TestResult {
    let mut admin = connect_superuser()?;
    let (session, event) = park(&mut admin, 0xC8)?;
    let target = (tenant_id(0xC8), event);
    let negative = run_as(&mut admin, "atago_admit", &session, CALL, target, -1);
    assert_eq!(code_of(negative).as_deref(), Some(common::SQLSTATE_RAISE));
    let missing = (tenant_id(0xC8), [0xEE; 16]);
    run_as(&mut admin, "atago_admit", &session, CALL, missing, 7)?;
    assert_eq!(stored_mark(&mut admin, 0xC8)?, None);
    Ok(())
}
