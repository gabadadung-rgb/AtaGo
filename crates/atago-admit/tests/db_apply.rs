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

mod common;
use common::*;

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
use atago_core::journal_rows::JournalRow;
use postgres::Client;
use std::cell::RefCell;
use std::collections::VecDeque;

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
        new_device_head: Some(new_head(&pending_inbox)),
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
        new_device_head: Some(new_head(&held_inbox)),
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
