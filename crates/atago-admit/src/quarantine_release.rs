//! Sealed owner quarantine release execution (ADR-0111 A4.3 - A4.6, migration 0014).
//!
//! Verifies the tenant owner-authorized release command signature (`ATAGO_QUARANTINE_RELEASE_V1:`),
//! validates each requested quarantined event under `#1..#12`, `#14a`, and `#13` (skipping `#14b`/`#14c`),
//! signs a KMS `ATAGO_ADMIT_SEAL_V1:ADMIT_LEDGER:` seal, calls `atago.release_quarantined_to_ledger()`,
//! and cascades any `PENDING_CAUSAL` children waiting on the newly ledgered event.

use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::admit::admit_with_outcome;
use atago_core::capability_check::check_certificate;
use atago_core::clock_drift_check::{check_clock_drift, AdmissionMode};
use atago_core::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, RELEASE_QUARANTINE_ACTION};
use atago_core::decision::{Decision, QuarantineReason as CoreQuarantineReason, RejectCode};
use atago_core::ids::{ActorId, DeviceId, EventId};
use atago_core::journal_rows::{extract_journal_rows, JournalRow};
use atago_core::payload_shape::decode_payload;
use atago_core::quarantine_release::{
    verify_quarantine_release_signature, QuarantineReleaseCommand,
};
use atago_core::seal::seal_preimage;
use postgres::Client;

use crate::admit_input::{build_admit_input_with_mode, AdmitContext};
use crate::admit_material::for_pending_reprocess;
use crate::apply::{
    ledger_event_hash, QUARANTINE_REASON_CLOCK_ROLLBACK, QUARANTINE_REASON_OFFLINE_WINDOW,
};
use crate::chain_head::read_chain_head;
use crate::constants::MAX_QUARANTINE_RELEASES_PER_ROUND;
use crate::entries_json::entries_to_json;
use crate::error::WorkerError;
use crate::inbox::{read_inbox_by_event_id, InboxRow};
use crate::lookup_actor::read_actor;
use crate::lookup_cert::{read_all_certs, CertMaterial};
use crate::pending_reprocess::reprocess_pendings_for;
use crate::pg_error::{map_pg_error, pg_error_class, PgErrorClass};
use crate::process_batch::{process_batch, read_material, BatchDeps, BatchReport};
use crate::process_event::{is_batch_fatal, PendingEventReport};
use crate::retry::apply_with_retry;
use crate::session::{begin_worker_tx, VerifiedTx, WorkerSession};
use crate::stale_horizon::expire_stale_devices;
use crate::unique::UniqueViolationKind;

const OUTCOME_RELEASED: &str = "RELEASED";
const OUTCOME_ALREADY_APPLIED: &str = "ALREADY_APPLIED";

/// Owner-signed command requesting release of one or more quarantined events (ADR-0111 A4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedQuarantineRelease {
    pub release_id: [u8; 16],
    pub actor_id: [u8; 16],
    pub issued_at_micros: i64,
    pub event_ids: Vec<[u8; 16]>,
    pub owner_sig_ed25519: [u8; ED25519_SIG_LEN],
}

/// Reason a release command itself failed verification before touching any event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseAuthError {
    EmptyEventList,
    InvalidTimestamp,
    FutureIssuedAt,
    OwnerKeyUnavailable,
    MissingActorOrCert,
    ForbiddenOrBadSignature,
    Worker(WorkerError),
}

/// Per-event outcome when processing a valid signed release command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventReleaseOutcome {
    Released {
        replayed_pending: Vec<PendingEventReport>,
        reprocess_error: Option<WorkerError>,
    },
    AlreadyApplied,
    DeferredLimitExceeded,
    NotFound,
    NonReleasableReason,
    DeviceNotActive,
    PendingParentMissing,
    RevalidationRejected(RejectCode),
    DuplicateReversalConflict,
    EntryIdCollision,
    RetriesExhausted,
    InvalidDatabaseState,
}

/// Report for one event inside a release report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventReleaseReport {
    pub event_id: [u8; 16],
    pub outcome: EventReleaseOutcome,
}

/// Outcome of processing one `SignedQuarantineRelease` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineReleaseReport {
    pub release_id: [u8; 16],
    pub results: Vec<EventReleaseReport>,
}

/// Result of one full worker round (`sync_inbox` batch followed by bounded quarantine releases).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundWithReleasesReport {
    pub batch: BatchReport,
    pub releases: Vec<Result<QuarantineReleaseReport, ReleaseAuthError>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventQuarantineState {
    AlreadyReleased,
    NotFound,
    Releasable,
    NonReleasable,
    Inconsistent,
}

enum SqlReleaseAttempt {
    Released,
    AlreadyApplied,
    ChainFork,
    DuplicateReversal,
    EntryIdCollision,
    OtherUnique,
    Worker(WorkerError),
}

/// Pure check of the owner-authorized release command signature, actor capability, and timestamp.
pub fn verify_release_command_pure(
    tenant_id: &[u8; 16],
    owner_pub: &[u8; ED25519_PUBKEY_LEN],
    actor_record: &ActorRecord,
    actor_certs: &[CertMaterial],
    clock_now_micros: i64,
    request: &SignedQuarantineRelease,
) -> Result<(), ReleaseAuthError> {
    if request.event_ids.is_empty() {
        return Err(ReleaseAuthError::EmptyEventList);
    }
    if request.issued_at_micros < 0 {
        return Err(ReleaseAuthError::InvalidTimestamp);
    }
    if check_clock_drift(request.issued_at_micros, clock_now_micros).is_err() {
        return Err(ReleaseAuthError::FutureIssuedAt);
    }
    if actor_record.actor_id.as_bytes() != &request.actor_id
        || actor_record.status != ActorStatus::Active
    {
        return Err(ReleaseAuthError::ForbiddenOrBadSignature);
    }
    let has_cert = actor_certs.iter().any(|cert| {
        check_certificate(
            cert.as_input(),
            owner_pub,
            tenant_id,
            &request.actor_id,
            RELEASE_QUARANTINE_ACTION,
            request.issued_at_micros,
        )
        .is_ok()
    });
    if !has_cert {
        return Err(ReleaseAuthError::ForbiddenOrBadSignature);
    }
    let event_ids: Vec<EventId> = request
        .event_ids
        .iter()
        .copied()
        .map(EventId::from_bytes)
        .collect();
    let cmd = QuarantineReleaseCommand {
        tenant_id,
        release_id: &request.release_id,
        actor_id: &actor_record.actor_id,
        issued_at_micros: request.issued_at_micros,
        event_ids: &event_ids,
    };
    verify_quarantine_release_signature(&cmd, &actor_record.ed25519_pub, &request.owner_sig_ed25519)
        .map_err(|_| ReleaseAuthError::ForbiddenOrBadSignature)
}

/// Processes a single signed quarantine release command with a round budget of
/// `MAX_QUARANTINE_RELEASES_PER_ROUND` (16) events.
pub fn process_quarantine_release(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    request: &SignedQuarantineRelease,
) -> Result<Result<QuarantineReleaseReport, ReleaseAuthError>, WorkerError> {
    let mut budget = MAX_QUARANTINE_RELEASES_PER_ROUND;
    process_quarantine_release_with_budget(client, session, deps, request, &mut budget)
}

/// Runs `process_batch` to drain `sync_inbox`, then processes owner release requests under one
/// shared `MAX_QUARANTINE_RELEASES_PER_ROUND` (16) event budget for the round (ADR-0111 A4.6).
pub fn process_batch_with_releases(
    client: &mut Client,
    session: &WorkerSession,
    worker_id: &str,
    deps: &BatchDeps<'_>,
    release_requests: &[SignedQuarantineRelease],
) -> Result<RoundWithReleasesReport, WorkerError> {
    let batch = process_batch(client, session, worker_id, deps)?;
    let mut budget = MAX_QUARANTINE_RELEASES_PER_ROUND;
    let mut releases = Vec::with_capacity(release_requests.len());
    for req in release_requests {
        releases.push(process_quarantine_release_with_budget(
            client,
            session,
            deps,
            req,
            &mut budget,
        )?);
    }
    Ok(RoundWithReleasesReport { batch, releases })
}

/// Processes one release command while decrementing `remaining_budget` for each active release attempt.
pub fn process_quarantine_release_with_budget(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    request: &SignedQuarantineRelease,
    remaining_budget: &mut usize,
) -> Result<Result<QuarantineReleaseReport, ReleaseAuthError>, WorkerError> {
    if request.event_ids.is_empty() {
        return Ok(Err(ReleaseAuthError::EmptyEventList));
    }
    if request.issued_at_micros < 0 {
        return Ok(Err(ReleaseAuthError::InvalidTimestamp));
    }
    if let Err(auth_err) = verify_command_with_db(client, session, deps, request)? {
        return Ok(Err(auth_err));
    }
    let now_us = deps.clock.now_micros()?;
    expire_stale_devices(client, session, now_us)?;
    let mut results = Vec::with_capacity(request.event_ids.len());
    for event_id in &request.event_ids {
        let outcome = if *remaining_budget == 0 {
            EventReleaseOutcome::DeferredLimitExceeded
        } else {
            let outcome = release_one_event(client, session, deps, request, event_id)?;
            if !matches!(
                outcome,
                EventReleaseOutcome::AlreadyApplied | EventReleaseOutcome::DeferredLimitExceeded
            ) {
                *remaining_budget = remaining_budget.saturating_sub(1);
            }
            outcome
        };
        results.push(EventReleaseReport {
            event_id: *event_id,
            outcome,
        });
    }
    Ok(Ok(QuarantineReleaseReport {
        release_id: request.release_id,
        results,
    }))
}

fn verify_command_with_db(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    request: &SignedQuarantineRelease,
) -> Result<Result<(), ReleaseAuthError>, WorkerError> {
    let now_us = deps.clock.now_micros()?;
    let owner_pub = match deps.owner_keys.owner_pub(&session.tenant_id) {
        Ok(Some(pub_key)) => pub_key,
        Ok(None) => return Ok(Err(ReleaseAuthError::OwnerKeyUnavailable)),
        Err(err) if is_batch_fatal(&err) => return Err(err),
        Err(err) => return Ok(Err(ReleaseAuthError::Worker(err))),
    };
    let (actor, certs) = match read_actor_and_certs(client, session, &request.actor_id)? {
        Ok(pair) => pair,
        Err(auth_err) => return Ok(Err(auth_err)),
    };
    Ok(verify_release_command_pure(
        &session.tenant_id,
        &owner_pub,
        &actor,
        &certs,
        now_us,
        request,
    ))
}

type ActorCertsResult = Result<(ActorRecord, Vec<CertMaterial>), ReleaseAuthError>;

fn read_actor_and_certs(
    client: &mut Client,
    session: &WorkerSession,
    actor_id: &[u8; 16],
) -> Result<ActorCertsResult, WorkerError> {
    let mut tx = begin_worker_tx(client, session)?;
    let aid = ActorId::from_bytes(*actor_id);
    let actor = match read_actor(&mut tx, &aid) {
        Ok(Some(found)) => found,
        Ok(None) => {
            tx.rollback()?;
            return Ok(Err(ReleaseAuthError::MissingActorOrCert));
        }
        Err(err) => {
            tx.rollback()?;
            return map_lookup_auth_err(err);
        }
    };
    let certs = match read_all_certs(&mut tx, &aid) {
        Ok(found) if found.is_empty() => {
            tx.rollback()?;
            return Ok(Err(ReleaseAuthError::MissingActorOrCert));
        }
        Ok(found) => found,
        Err(err) => {
            tx.rollback()?;
            return map_lookup_auth_err(err);
        }
    };
    tx.commit()?;
    Ok(Ok((actor, certs)))
}

fn map_lookup_auth_err(err: WorkerError) -> Result<ActorCertsResult, WorkerError> {
    if is_batch_fatal(&err) {
        Err(err)
    } else {
        Ok(Err(ReleaseAuthError::Worker(err)))
    }
}

fn release_one_event(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    request: &SignedQuarantineRelease,
    event_id: &[u8; 16],
) -> Result<EventReleaseOutcome, WorkerError> {
    match check_quarantine_state(client, session, event_id)? {
        EventQuarantineState::AlreadyReleased => return Ok(EventReleaseOutcome::AlreadyApplied),
        EventQuarantineState::NotFound => return Ok(EventReleaseOutcome::NotFound),
        EventQuarantineState::NonReleasable => return Ok(EventReleaseOutcome::NonReleasableReason),
        EventQuarantineState::Inconsistent => return Ok(EventReleaseOutcome::InvalidDatabaseState),
        EventQuarantineState::Releasable => {}
    }
    let Some(inbox) = read_event_inbox(client, session, event_id)? else {
        return Ok(EventReleaseOutcome::InvalidDatabaseState);
    };
    let material = match read_material(client, session, &inbox, deps.owner_keys)? {
        Ok(found) => for_pending_reprocess(found, &inbox),
        Err(err) if is_batch_fatal(&err) => return Err(err),
        Err(_) => return Ok(EventReleaseOutcome::InvalidDatabaseState),
    };
    let ctx = AdmitContext {
        registry: deps.registry,
        clock_now_micros: deps.clock.now_micros()?,
        offline_policy: deps.offline_policy,
    };
    // AdmissionMode::PendingReprocess with parked_at_micros == occurred_at_us runs #1..#12,
    // live #14a device standing, and #13 causal check while skipping #14b rollback and #14c age.
    let mode = AdmissionMode::PendingReprocess {
        parked_at_micros: inbox.occurred_at_us,
    };
    let outcome = admit_with_outcome(&build_admit_input_with_mode(&inbox, &material, &ctx, mode));
    match outcome.decision {
        Decision::Reject(code) => Ok(EventReleaseOutcome::RevalidationRejected(code)),
        Decision::Quarantine => match outcome.quarantine_reason {
            Some(CoreQuarantineReason::RevokedOrStaleDevice) => {
                Ok(EventReleaseOutcome::DeviceNotActive)
            }
            _ => Ok(EventReleaseOutcome::InvalidDatabaseState),
        },
        Decision::PendingCausal => Ok(EventReleaseOutcome::PendingParentMissing),
        Decision::AdmitLedger => execute_sql_release(client, session, deps, request, &inbox),
    }
}

fn check_quarantine_state(
    client: &mut Client,
    session: &WorkerSession,
    event_id: &[u8; 16],
) -> Result<EventQuarantineState, WorkerError> {
    let mut tx = begin_worker_tx(client, session)?;
    let state = read_quarantine_state(&mut tx, event_id)?;
    tx.commit()?;
    Ok(state)
}

fn read_quarantine_state(
    tx: &mut VerifiedTx<'_>,
    event_id: &[u8; 16],
) -> Result<EventQuarantineState, WorkerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let event_bytes: &[u8] = event_id;
    let row = tx
        .transaction()
        .query_one(
            "SELECT                (SELECT quarantine_reason FROM atago.quarantined_deltas                 WHERE tenant_id = encode($1::bytea, 'hex')::uuid                   AND event_id = encode($2::bytea, 'hex')::uuid),                EXISTS (SELECT 1 FROM atago.quarantine_resolutions                 WHERE tenant_id = encode($1::bytea, 'hex')::uuid                   AND event_id = encode($2::bytea, 'hex')::uuid),                EXISTS (SELECT 1 FROM atago.append_only_ledger                 WHERE tenant_id = encode($1::bytea, 'hex')::uuid                   AND event_id = encode($2::bytea, 'hex')::uuid)",
            &[&tenant_bytes, &event_bytes],
        )
        .map_err(|error| map_pg_error(&error))?;
    let reason: Option<String> = row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let in_resolutions: bool = row
        .try_get(1)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let in_ledger: bool = row
        .try_get(2)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    Ok(classify_state(reason.as_deref(), in_resolutions, in_ledger))
}

fn classify_state(
    reason: Option<&str>,
    in_resolutions: bool,
    in_ledger: bool,
) -> EventQuarantineState {
    if in_resolutions && in_ledger {
        return EventQuarantineState::AlreadyReleased;
    }
    if in_resolutions != in_ledger {
        return EventQuarantineState::Inconsistent;
    }
    match reason {
        None => EventQuarantineState::NotFound,
        Some(QUARANTINE_REASON_CLOCK_ROLLBACK) | Some(QUARANTINE_REASON_OFFLINE_WINDOW) => {
            EventQuarantineState::Releasable
        }
        Some(_) => EventQuarantineState::NonReleasable,
    }
}

fn read_event_inbox(
    client: &mut Client,
    session: &WorkerSession,
    event_id: &[u8; 16],
) -> Result<Option<InboxRow>, WorkerError> {
    let mut tx = begin_worker_tx(client, session)?;
    let row = read_inbox_by_event_id(&mut tx, event_id)?;
    tx.commit()?;
    Ok(row)
}

fn extract_rows_for_release(inbox: &InboxRow) -> Result<Vec<JournalRow>, WorkerError> {
    let (root, _) =
        decode_payload(&inbox.payload).map_err(|_| WorkerError::AdmissionInconsistent)?;
    let rows = extract_journal_rows(&root).map_err(|_| WorkerError::AdmissionInconsistent)?;
    if rows.is_empty() {
        return Err(WorkerError::AdmissionInconsistent);
    }
    Ok(rows)
}

fn execute_sql_release(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    request: &SignedQuarantineRelease,
    inbox: &InboxRow,
) -> Result<EventReleaseOutcome, WorkerError> {
    let Ok(rows) = extract_rows_for_release(inbox) else {
        return Ok(EventReleaseOutcome::InvalidDatabaseState);
    };
    let entries_json = entries_to_json(&rows);
    let outcome = apply_with_retry(|_| {
        attempt_sql_release(client, session, deps, request, inbox, &entries_json)
    });
    map_release_outcome(client, session, deps, &inbox.event_id, outcome)
}

fn map_release_outcome(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    event_id: &[u8; 16],
    outcome: Result<SqlReleaseAttempt, crate::outcome::ApplyFailure>,
) -> Result<EventReleaseOutcome, WorkerError> {
    match outcome {
        Ok(SqlReleaseAttempt::Released) => cascade_pending(client, session, deps, event_id),
        Ok(SqlReleaseAttempt::AlreadyApplied) => Ok(EventReleaseOutcome::AlreadyApplied),
        Ok(SqlReleaseAttempt::DuplicateReversal) => {
            Ok(EventReleaseOutcome::DuplicateReversalConflict)
        }
        Ok(SqlReleaseAttempt::EntryIdCollision) => Ok(EventReleaseOutcome::EntryIdCollision),
        Ok(SqlReleaseAttempt::OtherUnique | SqlReleaseAttempt::ChainFork) => {
            Ok(EventReleaseOutcome::InvalidDatabaseState)
        }
        Ok(SqlReleaseAttempt::Worker(err)) if is_batch_fatal(&err) => Err(err),
        Ok(SqlReleaseAttempt::Worker(_)) => Ok(EventReleaseOutcome::InvalidDatabaseState),
        Err(crate::outcome::ApplyFailure::RetriesExhausted)
        | Err(crate::outcome::ApplyFailure::Unique(UniqueViolationKind::ChainFork)) => {
            Ok(EventReleaseOutcome::RetriesExhausted)
        }
        Err(crate::outcome::ApplyFailure::Worker(err)) => Err(err),
        Err(_) => Ok(EventReleaseOutcome::InvalidDatabaseState),
    }
}

fn cascade_pending(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    event_id: &[u8; 16],
) -> Result<EventReleaseOutcome, WorkerError> {
    let (replayed_pending, reprocess_error) =
        match reprocess_pendings_for(client, session, deps, event_id, 0) {
            Ok(list) => (list, None),
            Err(err) if is_batch_fatal(&err) => return Err(err),
            Err(err) => (Vec::new(), Some(err)),
        };
    Ok(EventReleaseOutcome::Released {
        replayed_pending,
        reprocess_error,
    })
}

fn attempt_sql_release(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    request: &SignedQuarantineRelease,
    inbox: &InboxRow,
    entries_json: &str,
) -> Result<SqlReleaseAttempt, crate::outcome::ApplyFailure> {
    let mut tx = begin_worker_tx(client, session).map_err(crate::outcome::ApplyFailure::Worker)?;
    let res = call_sql_release(&mut tx, deps, request, inbox, entries_json);
    match res {
        Ok(SqlReleaseAttempt::ChainFork) => {
            tx.rollback()
                .map_err(crate::outcome::ApplyFailure::Worker)?;
            Err(crate::outcome::ApplyFailure::Unique(
                UniqueViolationKind::ChainFork,
            ))
        }
        Ok(other) => {
            if matches!(
                other,
                SqlReleaseAttempt::Released | SqlReleaseAttempt::AlreadyApplied
            ) {
                tx.commit().map_err(crate::outcome::ApplyFailure::Worker)?;
            } else {
                tx.rollback()
                    .map_err(crate::outcome::ApplyFailure::Worker)?;
            }
            Ok(other)
        }
        Err(err) => {
            tx.rollback()
                .map_err(crate::outcome::ApplyFailure::Worker)?;
            Err(crate::outcome::ApplyFailure::Worker(err))
        }
    }
}

fn call_sql_release(
    tx: &mut VerifiedTx<'_>,
    deps: &BatchDeps<'_>,
    request: &SignedQuarantineRelease,
    inbox: &InboxRow,
    entries_json: &str,
) -> Result<SqlReleaseAttempt, WorkerError> {
    let prev = read_chain_head(tx)?;
    let hash = ledger_event_hash(&prev, inbox);
    let preimage = seal_preimage(
        Decision::AdmitLedger,
        &inbox.tenant_id,
        &DeviceId::from_bytes(inbox.device_id),
        &EventId::from_bytes(inbox.event_id),
        &prev,
        &hash,
    )
    .ok_or(WorkerError::AdmissionInconsistent)?;
    let seal_sig = deps.signer.sign_seal(&preimage)?;

    let res = query_release_sql(
        tx,
        deps,
        request,
        inbox,
        &prev,
        &hash,
        &seal_sig,
        entries_json,
    );
    match res {
        Ok(row) => parse_sql_release_status(&row),
        Err(pg_err) => Ok(classify_pg_release_err(&pg_err)),
    }
}

#[allow(clippy::too_many_arguments)]
fn query_release_sql(
    tx: &mut VerifiedTx<'_>,
    deps: &BatchDeps<'_>,
    request: &SignedQuarantineRelease,
    inbox: &InboxRow,
    prev: &atago_core::ids::Hash32,
    hash: &atago_core::ids::Hash32,
    seal_sig: &[u8],
    entries_json: &str,
) -> Result<postgres::Row, postgres::Error> {
    let tenant_b: &[u8] = &inbox.tenant_id;
    let event_b: &[u8] = &inbox.event_id;
    let release_b: &[u8] = &request.release_id;
    let actor_b: &[u8] = &request.actor_id;
    let owner_sig_b: &[u8] = &request.owner_sig_ed25519;
    let prev_b: &[u8] = prev.as_bytes();
    let hash_b: &[u8] = hash.as_bytes();
    let key_id = deps.signer.key_id();
    tx.transaction().query_one(
        "SELECT atago.release_quarantined_to_ledger(
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
            encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid,
            $5::bigint, $6::bytea, $7::bytea, $8::bytea, $9::text::jsonb, $10::text, $11::bytea)",
        &[
            &tenant_b,
            &event_b,
            &release_b,
            &actor_b,
            &request.issued_at_micros,
            &owner_sig_b,
            &prev_b,
            &hash_b,
            &entries_json,
            &key_id,
            &seal_sig,
        ],
    )
}

fn parse_sql_release_status(row: &postgres::Row) -> Result<SqlReleaseAttempt, WorkerError> {
    let status: String = row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    match status.as_str() {
        OUTCOME_RELEASED => Ok(SqlReleaseAttempt::Released),
        OUTCOME_ALREADY_APPLIED => Ok(SqlReleaseAttempt::AlreadyApplied),
        _ => Err(WorkerError::InvalidDatabaseValue),
    }
}

fn classify_pg_release_err(pg_err: &postgres::Error) -> SqlReleaseAttempt {
    match pg_error_class(pg_err) {
        PgErrorClass::Unique(UniqueViolationKind::ChainFork) => SqlReleaseAttempt::ChainFork,
        PgErrorClass::Unique(UniqueViolationKind::DuplicateReversal) => {
            SqlReleaseAttempt::DuplicateReversal
        }
        PgErrorClass::Unique(UniqueViolationKind::EntryIdCollision) => {
            SqlReleaseAttempt::EntryIdCollision
        }
        PgErrorClass::Unique(UniqueViolationKind::EventAlreadyStored) => {
            SqlReleaseAttempt::AlreadyApplied
        }
        PgErrorClass::Unique(UniqueViolationKind::Other) => SqlReleaseAttempt::OtherUnique,
        PgErrorClass::PermissionDenied | PgErrorClass::Unavailable | PgErrorClass::Other(_) => {
            SqlReleaseAttempt::Worker(map_pg_error(pg_err))
        }
    }
}
