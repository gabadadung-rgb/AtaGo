//! Sealed owner quarantine release execution (ADR-0111 A4.3 - A4.6, migration 0014).
//!
//! Verifies the tenant owner-authorized release command signature (`ATAGO_QUARANTINE_RELEASE_V1:`),
//! validates each requested quarantined event under `#1..#12`, `#14a`, and `#13` (skipping `#14b`/`#14c`),
//! signs a KMS `ATAGO_ADMIT_SEAL_V1:ADMIT_LEDGER:` seal, calls `atago.release_quarantined_to_ledger()`,
//! and cascades any `PENDING_CAUSAL` children waiting on the newly ledgered event.

use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::admit::admit_with_outcome;
use atago_core::capability_check::{check_certificate, CertificateInput};
use atago_core::clock_drift_check::{check_clock_drift, AdmissionMode};
use atago_core::constants::{
    DISMISS_QUARANTINE_ACTION, ED25519_PUBKEY_LEN, ED25519_SIG_LEN, RELEASE_QUARANTINE_ACTION,
};
use atago_core::decision::{Decision, QuarantineReason as CoreQuarantineReason, RejectCode};
use atago_core::epoch_checkpoint::is_beyond_quarantine_ttl;
use atago_core::ids::{ActorId, DeviceId, EventId};
use atago_core::journal_rows::{extract_journal_rows, JournalRow};
use atago_core::payload_shape::decode_payload;
use atago_core::quarantine_release::{
    verify_quarantine_dismiss_signature, verify_quarantine_release_signature,
    QuarantineDismissCommand, QuarantineReleaseCommand,
};
use atago_core::seal::seal_preimage;
use atago_core::type_registry::{JournalPolicy, TypeRegistry};
use postgres::Client;

use crate::admit_input::{build_admit_input_with_mode, AdmitContext};
use crate::admit_material::for_pending_reprocess;
use crate::apply::{
    ledger_event_hash, QUARANTINE_REASON_CLOCK_ROLLBACK, QUARANTINE_REASON_DEVICE,
    QUARANTINE_REASON_DUPLICATE_REVERSAL, QUARANTINE_REASON_OFFLINE_WINDOW,
};
use crate::chain_head::read_chain_head;
use crate::constants::{CLAIM_STALE_SECS, MAX_QUARANTINE_RELEASES_PER_ROUND};
use crate::entries_json::{entries_to_json, uuid_text};
use crate::error::WorkerError;
use crate::inbox::{read_inbox_by_event_id, InboxRow};
use crate::journal_plan::journal_policy_label;
use crate::lookup_actor::read_actor;
use crate::lookup_cert::{read_all_certs, CertMaterial};
use crate::owner_keys::{read_db_owner_keys, DbOwnerKeysLookup};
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
const QUEUE_STATUS_PENDING: &str = "PENDING";
const QUEUE_STATUS_COMPLETED: &str = "COMPLETED";
const QUEUE_STATUS_REJECTED: &str = "REJECTED";
const QUEUE_CLAIM_LIMIT: i32 = 16;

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
    ExpiredBeyondTtl,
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
    Expired,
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

/// Queued owner quarantine release request claimed from PostgreSQL (ADR-0127).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedQuarantineRelease {
    pub request: SignedQuarantineRelease,
    pub pending_event_ids: Vec<[u8; 16]>,
}

/// Terminal or intermediate queue request state returned by SQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueRequestStatus {
    Pending,
    Completed,
    Rejected,
}

/// Outcome of processing one claimed queue request during a worker round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueueReleaseOutcomeReport {
    Processed {
        release_id: [u8; 16],
        final_status: QueueRequestStatus,
        results: Vec<EventReleaseReport>,
    },
    AuthRejected {
        release_id: [u8; 16],
        error: ReleaseAuthError,
        final_status: QueueRequestStatus,
    },
    ClaimReleasedTransient {
        release_id: [u8; 16],
        error: ReleaseAuthError,
    },
}

/// Summary of draining the Jalur B quarantine release queue for one tenant in a round.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QueueReleaseReport {
    pub claimed: usize,
    pub outcomes: Vec<QueueReleaseOutcomeReport>,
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
    let results = process_event_list_with_budget(
        client,
        session,
        deps,
        request,
        &request.event_ids,
        remaining_budget,
    )?;
    Ok(Ok(QuarantineReleaseReport {
        release_id: request.release_id,
        results,
    }))
}

/// Claims and processes queued Jalur B quarantine release commands under a bounded round budget
/// (`MAX_QUARANTINE_RELEASES_PER_ROUND` = 16) (ADR-0127).
pub fn process_quarantine_release_queue(
    client: &mut Client,
    session: &WorkerSession,
    worker_id: &str,
    deps: &BatchDeps<'_>,
) -> Result<QueueReleaseReport, WorkerError> {
    let claimed = claim_quarantine_step(client, session, worker_id)?;
    if claimed.is_empty() {
        return Ok(QueueReleaseReport::default());
    }
    let now_us = deps.clock.now_micros()?;
    expire_stale_devices(client, session, now_us)?;

    let mut remaining_budget = MAX_QUARANTINE_RELEASES_PER_ROUND;
    let mut outcomes = Vec::with_capacity(claimed.len());
    for queued in &claimed {
        if let Err(auth_err) = verify_command_with_db(client, session, deps, &queued.request)? {
            if let ReleaseAuthError::Worker(ref werr) = auth_err {
                if is_batch_fatal(werr) {
                    return Err(werr.clone());
                }
            }
            if let Some(code) = release_auth_error_code(&auth_err) {
                let final_status = record_queue_outcome(
                    client,
                    session,
                    worker_id,
                    &queued.request.release_id,
                    Some(code),
                    None,
                )?;
                outcomes.push(QueueReleaseOutcomeReport::AuthRejected {
                    release_id: queued.request.release_id,
                    error: auth_err,
                    final_status,
                });
            } else {
                let _ = record_queue_outcome(
                    client,
                    session,
                    worker_id,
                    &queued.request.release_id,
                    None,
                    None,
                )?;
                outcomes.push(QueueReleaseOutcomeReport::ClaimReleasedTransient {
                    release_id: queued.request.release_id,
                    error: auth_err,
                });
            }
            continue;
        }
        let results = process_event_list_with_budget(
            client,
            session,
            deps,
            &queued.request,
            &queued.pending_event_ids,
            &mut remaining_budget,
        )?;
        let json = item_outcomes_to_json(&results);
        let final_status = record_queue_outcome(
            client,
            session,
            worker_id,
            &queued.request.release_id,
            None,
            Some(&json),
        )?;
        outcomes.push(QueueReleaseOutcomeReport::Processed {
            release_id: queued.request.release_id,
            final_status,
            results,
        });
    }

    Ok(QueueReleaseReport {
        claimed: claimed.len(),
        outcomes,
    })
}

fn process_event_list_with_budget(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    request: &SignedQuarantineRelease,
    target_event_ids: &[[u8; 16]],
    remaining_budget: &mut usize,
) -> Result<Vec<EventReleaseReport>, WorkerError> {
    let mut results = Vec::with_capacity(target_event_ids.len());
    for event_id in target_event_ids {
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
    Ok(results)
}

fn claim_quarantine_step(
    client: &mut Client,
    session: &WorkerSession,
    worker_id: &str,
) -> Result<Vec<QueuedQuarantineRelease>, WorkerError> {
    if worker_id.trim().is_empty() {
        return Err(WorkerError::InvalidWorkerId);
    }
    let stale_secs =
        i32::try_from(CLAIM_STALE_SECS).map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let mut tx = begin_worker_tx(client, session)?;
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let rows = match tx.transaction().query(
        "SELECT uuid_send(q.release_id), \
                uuid_send(q.actor_id), \
                q.issued_at_us, \
                ARRAY(SELECT uuid_send(x) FROM unnest(q.event_ids) WITH ORDINALITY AS u(x, p) ORDER BY u.p), \
                q.owner_sig_ed25519, \
                ARRAY(SELECT uuid_send(x) FROM unnest(q.pending_event_ids) WITH ORDINALITY AS u(x, p) ORDER BY u.p) \
         FROM atago.worker_claim_quarantine_releases(\
             encode($1::bytea, 'hex')::uuid, $2::text, $3::integer, $4::integer) AS q",
        &[&tenant_bytes, &worker_id, &QUEUE_CLAIM_LIMIT, &stale_secs],
    ) {
        Ok(rows) => rows,
        Err(err) => {
            let _ = tx.rollback();
            return Err(map_pg_error(&err));
        }
    };
    let mut claimed = Vec::with_capacity(rows.len());
    for row in &rows {
        match decode_queued_release(row) {
            Ok(item) => claimed.push(item),
            Err(err) => {
                let _ = tx.rollback();
                return Err(err);
            }
        }
    }
    tx.commit()?;
    Ok(claimed)
}

fn decode_queued_release(row: &postgres::Row) -> Result<QueuedQuarantineRelease, WorkerError> {
    let release_id = decode_uuid16(row, 0)?;
    let actor_id = decode_uuid16(row, 1)?;
    let issued_at_micros: i64 = row
        .try_get(2)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let raw_event_ids: Vec<Vec<u8>> = row
        .try_get(3)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let raw_sig: Vec<u8> = row
        .try_get(4)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let raw_pending_ids: Vec<Vec<u8>> = row
        .try_get(5)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;

    if raw_event_ids.is_empty() {
        return Err(WorkerError::InvalidDatabaseValue);
    }
    let mut event_ids = Vec::with_capacity(raw_event_ids.len());
    for raw in raw_event_ids {
        let fixed = <[u8; 16]>::try_from(raw).map_err(|_| WorkerError::InvalidDatabaseValue)?;
        event_ids.push(fixed);
    }
    let owner_sig_ed25519 = <[u8; ED25519_SIG_LEN]>::try_from(raw_sig)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let mut pending_event_ids = Vec::with_capacity(raw_pending_ids.len());
    for raw in raw_pending_ids {
        let fixed = <[u8; 16]>::try_from(raw).map_err(|_| WorkerError::InvalidDatabaseValue)?;
        pending_event_ids.push(fixed);
    }
    Ok(QueuedQuarantineRelease {
        request: SignedQuarantineRelease {
            release_id,
            actor_id,
            issued_at_micros,
            event_ids,
            owner_sig_ed25519,
        },
        pending_event_ids,
    })
}

fn decode_uuid16(row: &postgres::Row, idx: usize) -> Result<[u8; 16], WorkerError> {
    let raw: Vec<u8> = row
        .try_get(idx)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    <[u8; 16]>::try_from(raw).map_err(|_| WorkerError::InvalidDatabaseValue)
}

fn record_queue_outcome(
    client: &mut Client,
    session: &WorkerSession,
    worker_id: &str,
    release_id: &[u8; 16],
    auth_error: Option<&str>,
    item_outcomes_json: Option<&str>,
) -> Result<QueueRequestStatus, WorkerError> {
    if worker_id.trim().is_empty() {
        return Err(WorkerError::InvalidWorkerId);
    }
    let mut tx = begin_worker_tx(client, session)?;
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let release_bytes: &[u8] = release_id;
    let row = match tx.transaction().query_one(
        "SELECT atago.worker_record_quarantine_release_outcome(\
             encode($1::bytea, 'hex')::uuid, \
             encode($2::bytea, 'hex')::uuid, \
             $3::text, \
             $4::text, \
             $5::text::jsonb)",
        &[
            &tenant_bytes,
            &release_bytes,
            &worker_id,
            &auth_error,
            &item_outcomes_json,
        ],
    ) {
        Ok(row) => row,
        Err(err) => {
            let _ = tx.rollback();
            return Err(map_pg_error(&err));
        }
    };
    tx.commit()?;
    let status: String = row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    parse_queue_request_status(&status).ok_or(WorkerError::InvalidDatabaseValue)
}

/// Parses a request status text returned by `atago.worker_record_quarantine_release_outcome`.
pub fn parse_queue_request_status(raw: &str) -> Option<QueueRequestStatus> {
    match raw {
        QUEUE_STATUS_PENDING => Some(QueueRequestStatus::Pending),
        QUEUE_STATUS_COMPLETED => Some(QueueRequestStatus::Completed),
        QUEUE_STATUS_REJECTED => Some(QueueRequestStatus::Rejected),
        _ => None,
    }
}

/// Maps permanent command-level authentication errors to stable SQL error codes; returns `None`
/// for transient errors whose claim must be released back to `PENDING`.
pub fn release_auth_error_code(err: &ReleaseAuthError) -> Option<&'static str> {
    match err {
        ReleaseAuthError::EmptyEventList => Some("EMPTY_EVENT_LIST"),
        ReleaseAuthError::InvalidTimestamp => Some("INVALID_TIMESTAMP"),
        ReleaseAuthError::FutureIssuedAt => Some("FUTURE_ISSUED_AT"),
        ReleaseAuthError::MissingActorOrCert => Some("MISSING_ACTOR_OR_CERT"),
        ReleaseAuthError::ForbiddenOrBadSignature => Some("FORBIDDEN_OR_BAD_SIGNATURE"),
        ReleaseAuthError::OwnerKeyUnavailable | ReleaseAuthError::Worker(_) => None,
    }
}

/// Serializes per-item quarantine release outcomes as JSON for
/// `atago.worker_record_quarantine_release_outcome(p_item_outcomes)`.
pub fn item_outcomes_to_json(results: &[EventReleaseReport]) -> String {
    let mut out = String::from("[");
    for (index, item) in results.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let (status, reject_code) = outcome_json_fields(&item.outcome);
        out.push_str("{\"event_id\":\"");
        out.push_str(&uuid_text(&item.event_id));
        out.push_str("\",\"status\":\"");
        out.push_str(status);
        out.push('"');
        if let Some(code) = reject_code {
            out.push_str(",\"reject_code\":\"");
            out.push_str(code);
            out.push('"');
        }
        out.push('}');
    }
    out.push(']');
    out
}

fn outcome_json_fields(outcome: &EventReleaseOutcome) -> (&'static str, Option<&'static str>) {
    match outcome {
        EventReleaseOutcome::Released { .. } => ("RELEASED", None),
        EventReleaseOutcome::AlreadyApplied => ("ALREADY_APPLIED", None),
        EventReleaseOutcome::DeferredLimitExceeded => ("DEFERRED_LIMIT_EXCEEDED", None),
        EventReleaseOutcome::NotFound => ("NOT_FOUND", None),
        EventReleaseOutcome::NonReleasableReason => ("NON_RELEASABLE_REASON", None),
        EventReleaseOutcome::ExpiredBeyondTtl => ("QUARANTINE_EXPIRED", None),
        EventReleaseOutcome::DeviceNotActive => ("DEVICE_NOT_ACTIVE", None),
        EventReleaseOutcome::PendingParentMissing => ("PENDING_PARENT_MISSING", None),
        EventReleaseOutcome::RevalidationRejected(code) => {
            ("REVALIDATION_REJECTED", Some(code.name()))
        }
        EventReleaseOutcome::DuplicateReversalConflict => ("DUPLICATE_REVERSAL_CONFLICT", None),
        EventReleaseOutcome::EntryIdCollision => ("ENTRY_ID_COLLISION", None),
        EventReleaseOutcome::RetriesExhausted => ("RETRIES_EXHAUSTED", None),
        EventReleaseOutcome::InvalidDatabaseState => ("INVALID_DATABASE_STATE", None),
    }
}

/// Verifies a quarantine-release command against one or more trusted owner public keys
/// (`ACTIVE` and `GRACE`, ADR-0099 / ADR-0133). Returns `OwnerKeyUnavailable` if `owner_pubs`
/// is empty, or the non-auth validation error if every key fails with `ForbiddenOrBadSignature`.
pub fn verify_release_command_with_keys(
    tenant_id: &[u8; 16],
    owner_pubs: &[[u8; ED25519_PUBKEY_LEN]],
    actor_record: &ActorRecord,
    actor_certs: &[CertMaterial],
    clock_now_micros: i64,
    request: &SignedQuarantineRelease,
) -> Result<(), ReleaseAuthError> {
    if owner_pubs.is_empty() {
        return Err(ReleaseAuthError::OwnerKeyUnavailable);
    }
    let mut last_err = ReleaseAuthError::ForbiddenOrBadSignature;
    for owner_pub in owner_pubs {
        match verify_release_command_pure(
            tenant_id,
            owner_pub,
            actor_record,
            actor_certs,
            clock_now_micros,
            request,
        ) {
            Ok(()) => return Ok(()),
            Err(err @ ReleaseAuthError::EmptyEventList)
            | Err(err @ ReleaseAuthError::InvalidTimestamp)
            | Err(err @ ReleaseAuthError::FutureIssuedAt) => return Err(err),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

fn verify_command_with_db(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    request: &SignedQuarantineRelease,
) -> Result<Result<(), ReleaseAuthError>, WorkerError> {
    let now_us = deps.clock.now_micros()?;
    let configured_pubs = match deps.owner_keys.trusted_owner_pubs(&session.tenant_id) {
        Ok(pubs) => pubs,
        Err(err) if is_batch_fatal(&err) => return Err(err),
        Err(err) => return Ok(Err(ReleaseAuthError::Worker(err))),
    };
    let (actor, certs, db_lookup) = match read_actor_and_certs(client, session, &request.actor_id)?
    {
        Ok(triple) => triple,
        Err(auth_err) => return Ok(Err(auth_err)),
    };
    let owner_pubs: Vec<[u8; ED25519_PUBKEY_LEN]> = match db_lookup {
        DbOwnerKeysLookup::Authoritative(keys) => keys.into_iter().map(|k| k.pub_key).collect(),
        DbOwnerKeysLookup::NotProvisioned => configured_pubs,
    };
    if owner_pubs.is_empty() {
        return Ok(Err(ReleaseAuthError::OwnerKeyUnavailable));
    }
    Ok(verify_release_command_with_keys(
        &session.tenant_id,
        &owner_pubs,
        &actor,
        &certs,
        now_us,
        request,
    ))
}

type ActorCertsResult =
    Result<(ActorRecord, Vec<CertMaterial>, DbOwnerKeysLookup), ReleaseAuthError>;

fn read_actor_and_certs(
    client: &mut Client,
    session: &WorkerSession,
    actor_id: &[u8; 16],
) -> Result<ActorCertsResult, WorkerError> {
    let mut tx = begin_worker_tx(client, session)?;
    let db_lookup = match read_db_owner_keys(&mut tx) {
        Ok(found) => found,
        Err(err) => {
            tx.rollback()?;
            return map_lookup_auth_err(err);
        }
    };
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
    Ok(Ok((actor, certs, db_lookup)))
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
    let now_us = deps.clock.now_micros()?;
    match check_quarantine_state(client, session, event_id, now_us)? {
        EventQuarantineState::AlreadyReleased => return Ok(EventReleaseOutcome::AlreadyApplied),
        EventQuarantineState::NotFound => return Ok(EventReleaseOutcome::NotFound),
        EventQuarantineState::NonReleasable => return Ok(EventReleaseOutcome::NonReleasableReason),
        EventQuarantineState::Expired => return Ok(EventReleaseOutcome::ExpiredBeyondTtl),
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
    now_micros: i64,
) -> Result<EventQuarantineState, WorkerError> {
    let mut tx = begin_worker_tx(client, session)?;
    let state = read_quarantine_state(&mut tx, event_id, now_micros)?;
    tx.commit()?;
    Ok(state)
}

fn read_quarantine_state(
    tx: &mut VerifiedTx<'_>,
    event_id: &[u8; 16],
    now_micros: i64,
) -> Result<EventQuarantineState, WorkerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let event_bytes: &[u8] = event_id;
    let row = tx
        .transaction()
        .query_one(
            "SELECT                 (SELECT quarantine_reason FROM atago.quarantined_deltas                  WHERE tenant_id = encode($1::bytea, 'hex')::uuid                    AND event_id = encode($2::bytea, 'hex')::uuid),                 (SELECT occurred_at_us FROM atago.quarantined_deltas                  WHERE tenant_id = encode($1::bytea, 'hex')::uuid                    AND event_id = encode($2::bytea, 'hex')::uuid),                 (SELECT resolution FROM atago.quarantine_resolutions                  WHERE tenant_id = encode($1::bytea, 'hex')::uuid                    AND event_id = encode($2::bytea, 'hex')::uuid),                 EXISTS (SELECT 1 FROM atago.append_only_ledger                  WHERE tenant_id = encode($1::bytea, 'hex')::uuid                    AND event_id = encode($2::bytea, 'hex')::uuid),                 EXISTS (SELECT 1 FROM atago.quarantine_expirations                  WHERE tenant_id = encode($1::bytea, 'hex')::uuid                    AND event_id = encode($2::bytea, 'hex')::uuid)",
            &[&tenant_bytes, &event_bytes],
        )
        .map_err(|error| map_pg_error(&error))?;
    let reason: Option<String> = row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let occurred_at_us: Option<i64> = row
        .try_get(1)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let resolution: Option<String> = row
        .try_get(2)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let in_ledger: bool = row
        .try_get(3)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let in_expirations: bool = row
        .try_get(4)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    Ok(classify_state(
        reason.as_deref(),
        occurred_at_us,
        resolution.as_deref(),
        in_ledger,
        in_expirations,
        now_micros,
    ))
}

fn classify_state(
    reason: Option<&str>,
    occurred_at_us: Option<i64>,
    resolution: Option<&str>,
    in_ledger: bool,
    in_expirations: bool,
    now_micros: i64,
) -> EventQuarantineState {
    match (resolution, in_ledger) {
        (Some("RELEASED"), true) => return EventQuarantineState::AlreadyReleased,
        (Some("DISMISSED"), false) => return EventQuarantineState::NonReleasable,
        (Some(_), _) | (None, true) => return EventQuarantineState::Inconsistent,
        (None, false) => {}
    }
    if in_expirations {
        return EventQuarantineState::Expired;
    }
    match reason {
        None => EventQuarantineState::NotFound,
        Some(QUARANTINE_REASON_CLOCK_ROLLBACK)
        | Some(QUARANTINE_REASON_OFFLINE_WINDOW)
        | Some(QUARANTINE_REASON_DEVICE) => match occurred_at_us {
            Some(occ) if is_beyond_quarantine_ttl(occ, now_micros) => EventQuarantineState::Expired,
            Some(_) => EventQuarantineState::Releasable,
            None => EventQuarantineState::Inconsistent,
        },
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

fn extract_rows_for_release(
    inbox: &InboxRow,
    registry: &TypeRegistry,
) -> Result<(Vec<JournalRow>, JournalPolicy), WorkerError> {
    let (root, view) =
        decode_payload(&inbox.payload).map_err(|_| WorkerError::AdmissionInconsistent)?;
    let policy = registry.journal_policy(view.event_type);
    let rows = extract_journal_rows(&root).map_err(|_| WorkerError::AdmissionInconsistent)?;
    match policy {
        JournalPolicy::Required => {
            if rows.is_empty() {
                return Err(WorkerError::AdmissionInconsistent);
            }
        }
        JournalPolicy::Forbidden => {
            if !rows.is_empty() {
                return Err(WorkerError::AdmissionInconsistent);
            }
        }
    }
    Ok((rows, policy))
}

fn execute_sql_release(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    request: &SignedQuarantineRelease,
    inbox: &InboxRow,
) -> Result<EventReleaseOutcome, WorkerError> {
    let Ok((rows, policy)) = extract_rows_for_release(inbox, deps.registry) else {
        return Ok(EventReleaseOutcome::InvalidDatabaseState);
    };
    let entries_json = entries_to_json(&rows);
    let policy_label = journal_policy_label(policy);
    let outcome = apply_with_retry(|_| {
        attempt_sql_release(
            client,
            session,
            deps,
            request,
            inbox,
            &entries_json,
            policy_label,
        )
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

struct SqlReleaseParams<'a> {
    key_id: &'a str,
    request: &'a SignedQuarantineRelease,
    inbox: &'a InboxRow,
    prev: &'a atago_core::ids::Hash32,
    hash: &'a atago_core::ids::Hash32,
    seal_sig: &'a [u8],
    entries_json: &'a str,
    journal_policy: &'a str,
}

fn attempt_sql_release(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    request: &SignedQuarantineRelease,
    inbox: &InboxRow,
    entries_json: &str,
    journal_policy: &str,
) -> Result<SqlReleaseAttempt, crate::outcome::ApplyFailure> {
    let mut tx = begin_worker_tx(client, session).map_err(crate::outcome::ApplyFailure::Worker)?;
    let res = call_sql_release(&mut tx, deps, request, inbox, entries_json, journal_policy);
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
    journal_policy: &str,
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

    let params = SqlReleaseParams {
        key_id: deps.signer.key_id(),
        request,
        inbox,
        prev: &prev,
        hash: &hash,
        seal_sig: &seal_sig,
        entries_json,
        journal_policy,
    };
    let res = query_release_sql(tx, &params);
    match res {
        Ok(row) => parse_sql_release_status(&row),
        Err(pg_err) => Ok(classify_pg_release_err(&pg_err)),
    }
}

fn query_release_sql(
    tx: &mut VerifiedTx<'_>,
    params: &SqlReleaseParams<'_>,
) -> Result<postgres::Row, postgres::Error> {
    let tenant_b: &[u8] = &params.inbox.tenant_id;
    let event_b: &[u8] = &params.inbox.event_id;
    let release_b: &[u8] = &params.request.release_id;
    let actor_b: &[u8] = &params.request.actor_id;
    let owner_sig_b: &[u8] = &params.request.owner_sig_ed25519;
    let prev_b: &[u8] = params.prev.as_bytes();
    let hash_b: &[u8] = params.hash.as_bytes();
    tx.transaction().query_one(
        "SELECT atago.release_quarantined_to_ledger(
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
            encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid,
            $5::bigint, $6::bytea, $7::bytea, $8::bytea, $9::text::jsonb,
            $10::text, $11::bytea, $12::text)",
        &[
            &tenant_b,
            &event_b,
            &release_b,
            &actor_b,
            &params.request.issued_at_micros,
            &owner_sig_b,
            &prev_b,
            &hash_b,
            &params.entries_json,
            &params.key_id,
            &params.seal_sig,
            &params.journal_policy,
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

const OUTCOME_DISMISSED: &str = "DISMISSED";
const OUTCOME_ALREADY_DISMISSED: &str = "ALREADY_DISMISSED";

/// Owner-signed command requesting dismissal of one or more `DUPLICATE_REVERSAL` quarantined events (ADR-0041, ADR-0135).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedQuarantineDismiss {
    pub dismiss_id: [u8; 16],
    pub actor_id: [u8; 16],
    pub issued_at_micros: i64,
    pub reason: String,
    pub event_ids: Vec<[u8; 16]>,
    pub owner_sig_ed25519: [u8; ED25519_SIG_LEN],
}

/// Reason a dismiss command failed verification before touching any event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DismissAuthError {
    EmptyEventList,
    InvalidTimestamp,
    FutureIssuedAt,
    NonDismissibleReason,
    OwnerKeyUnavailable,
    MissingActorOrCert,
    ForbiddenOrBadSignature,
    Worker(WorkerError),
}

impl std::fmt::Display for DismissAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyEventList => write!(f, "daftar event dismiss karantina kosong"),
            Self::InvalidTimestamp => write!(f, "timestamp dismiss karantina tidak valid"),
            Self::FutureIssuedAt => {
                write!(f, "issued_at dismiss karantina terlalu jauh di masa depan")
            }
            Self::NonDismissibleReason => {
                write!(f, "alasan dismiss karantina harus DUPLICATE_REVERSAL")
            }
            Self::OwnerKeyUnavailable => write!(f, "kunci owner tidak tersedia"),
            Self::MissingActorOrCert => write!(f, "aktor atau sertifikat dismiss tidak ditemukan"),
            Self::ForbiddenOrBadSignature => {
                write!(f, "kapabilitas atau tanda tangan dismiss tidak valid")
            }
            Self::Worker(err) => write!(f, "error worker saat dismiss karantina: {err}"),
        }
    }
}

impl std::error::Error for DismissAuthError {}

/// Per-event outcome when processing a valid signed dismiss command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventDismissOutcome {
    Dismissed,
    AlreadyDismissed,
    ExpiredBeyondTtl,
    NotFound,
    NonDismissibleReason,
    AlreadyInLedger,
    InvalidDatabaseState,
}

/// Report for one event inside a dismiss report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventDismissReport {
    pub event_id: [u8; 16],
    pub outcome: EventDismissOutcome,
}

/// Outcome of processing one `SignedQuarantineDismiss` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineDismissReport {
    pub dismiss_id: [u8; 16],
    pub results: Vec<EventDismissReport>,
}

/// Queued owner quarantine dismiss request claimed from PostgreSQL (ADR-0135).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedQuarantineDismiss {
    pub request: SignedQuarantineDismiss,
    pub pending_event_ids: Vec<[u8; 16]>,
}

/// Outcome of processing one claimed dismiss queue request during a worker round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueueDismissOutcomeReport {
    Processed {
        dismiss_id: [u8; 16],
        final_status: QueueRequestStatus,
        results: Vec<EventDismissReport>,
    },
    AuthRejected {
        dismiss_id: [u8; 16],
        error: DismissAuthError,
        final_status: QueueRequestStatus,
    },
    ClaimReleasedTransient {
        dismiss_id: [u8; 16],
        error: DismissAuthError,
    },
}

/// Summary of draining the Jalur B quarantine dismiss queue for one tenant in a round.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QueueDismissReport {
    pub claimed: usize,
    pub outcomes: Vec<QueueDismissOutcomeReport>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventDismissState {
    Dismissible,
    AlreadyDismissed,
    NotFound,
    NonDismissible,
    Expired,
    AlreadyInLedger,
    Inconsistent,
}

/// Pure check of owner-authorized dismiss command reason, capability, timestamp, and Ed25519 signature.
pub fn verify_dismiss_command_pure(
    tenant_id: &[u8; 16],
    owner_pub: &[u8; ED25519_PUBKEY_LEN],
    actor_record: &ActorRecord,
    actor_certs: &[CertificateInput<'_>],
    clock_now_micros: i64,
    request: &SignedQuarantineDismiss,
) -> Result<(), DismissAuthError> {
    if request.event_ids.is_empty() {
        return Err(DismissAuthError::EmptyEventList);
    }
    if request.issued_at_micros < 0 {
        return Err(DismissAuthError::InvalidTimestamp);
    }
    if check_clock_drift(request.issued_at_micros, clock_now_micros).is_err() {
        return Err(DismissAuthError::FutureIssuedAt);
    }
    if request.reason != QUARANTINE_REASON_DUPLICATE_REVERSAL {
        return Err(DismissAuthError::NonDismissibleReason);
    }
    if actor_record.actor_id.as_bytes() != &request.actor_id
        || actor_record.status != ActorStatus::Active
    {
        return Err(DismissAuthError::ForbiddenOrBadSignature);
    }
    let has_cert = actor_certs.iter().any(|cert| {
        check_certificate(
            *cert,
            owner_pub,
            tenant_id,
            &request.actor_id,
            DISMISS_QUARANTINE_ACTION,
            request.issued_at_micros,
        )
        .is_ok()
    });
    if !has_cert {
        return Err(DismissAuthError::ForbiddenOrBadSignature);
    }
    let event_ids: Vec<EventId> = request
        .event_ids
        .iter()
        .copied()
        .map(EventId::from_bytes)
        .collect();
    let cmd = QuarantineDismissCommand {
        tenant_id,
        dismiss_id: &request.dismiss_id,
        actor_id: &actor_record.actor_id,
        issued_at_micros: request.issued_at_micros,
        reason: &request.reason,
        event_ids: &event_ids,
    };
    verify_quarantine_dismiss_signature(&cmd, &actor_record.ed25519_pub, &request.owner_sig_ed25519)
        .map_err(|_| DismissAuthError::ForbiddenOrBadSignature)
}

/// Verifies a quarantine-dismiss command against one or more trusted owner public keys.
pub fn verify_dismiss_command_with_keys(
    tenant_id: &[u8; 16],
    owner_pubs: &[[u8; ED25519_PUBKEY_LEN]],
    actor_record: &ActorRecord,
    actor_certs: &[CertificateInput<'_>],
    clock_now_micros: i64,
    request: &SignedQuarantineDismiss,
) -> Result<(), DismissAuthError> {
    if owner_pubs.is_empty() {
        return Err(DismissAuthError::OwnerKeyUnavailable);
    }
    let mut last_err = DismissAuthError::ForbiddenOrBadSignature;
    for owner_pub in owner_pubs {
        match verify_dismiss_command_pure(
            tenant_id,
            owner_pub,
            actor_record,
            actor_certs,
            clock_now_micros,
            request,
        ) {
            Ok(()) => return Ok(()),
            Err(err @ DismissAuthError::EmptyEventList)
            | Err(err @ DismissAuthError::InvalidTimestamp)
            | Err(err @ DismissAuthError::FutureIssuedAt)
            | Err(err @ DismissAuthError::NonDismissibleReason) => return Err(err),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

/// Maps permanent dismiss authentication errors to SQL codes; returns `None` for transient errors.
pub fn dismiss_auth_error_code(err: &DismissAuthError) -> Option<&'static str> {
    match err {
        DismissAuthError::EmptyEventList => Some("EMPTY_EVENT_LIST"),
        DismissAuthError::InvalidTimestamp => Some("INVALID_TIMESTAMP"),
        DismissAuthError::FutureIssuedAt => Some("FUTURE_ISSUED_AT"),
        DismissAuthError::NonDismissibleReason => Some("NON_DISMISSIBLE_REASON"),
        DismissAuthError::MissingActorOrCert => Some("MISSING_ACTOR_OR_CERT"),
        DismissAuthError::ForbiddenOrBadSignature => Some("FORBIDDEN_OR_BAD_SIGNATURE"),
        DismissAuthError::OwnerKeyUnavailable | DismissAuthError::Worker(_) => None,
    }
}

/// Serializes per-item dismiss outcomes as JSON for `atago.worker_record_quarantine_dismiss_outcome`.
pub fn dismiss_item_outcomes_to_json(results: &[EventDismissReport]) -> String {
    let mut out = String::from("[");
    for (index, item) in results.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        let status = match item.outcome {
            EventDismissOutcome::Dismissed => "DISMISSED",
            EventDismissOutcome::AlreadyDismissed => "ALREADY_DISMISSED",
            EventDismissOutcome::ExpiredBeyondTtl => "QUARANTINE_EXPIRED",
            EventDismissOutcome::NotFound => "NOT_FOUND",
            EventDismissOutcome::NonDismissibleReason => "NON_DISMISSIBLE_REASON",
            EventDismissOutcome::AlreadyInLedger => "ALREADY_IN_LEDGER",
            EventDismissOutcome::InvalidDatabaseState => "INVALID_DATABASE_STATE",
        };
        out.push_str("{\"event_id\":\"");
        out.push_str(&uuid_text(&item.event_id));
        out.push_str("\",\"status\":\"");
        out.push_str(status);
        out.push_str("\"}");
    }
    out.push(']');
    out
}

/// Processes a single signed quarantine dismiss command directly against PostgreSQL.
pub fn process_quarantine_dismiss(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    request: &SignedQuarantineDismiss,
) -> Result<Result<QuarantineDismissReport, DismissAuthError>, WorkerError> {
    if request.event_ids.is_empty() {
        return Ok(Err(DismissAuthError::EmptyEventList));
    }
    if request.issued_at_micros < 0 {
        return Ok(Err(DismissAuthError::InvalidTimestamp));
    }
    if let Err(auth_err) = verify_dismiss_with_db(client, session, deps, request)? {
        return Ok(Err(auth_err));
    }
    let results = process_dismiss_event_list(client, session, deps, request, &request.event_ids)?;
    Ok(Ok(QuarantineDismissReport {
        dismiss_id: request.dismiss_id,
        results,
    }))
}

/// Claims and processes queued Jalur B quarantine dismiss commands for one tenant.
pub fn process_quarantine_dismiss_queue(
    client: &mut Client,
    session: &WorkerSession,
    worker_id: &str,
    deps: &BatchDeps<'_>,
) -> Result<QueueDismissReport, WorkerError> {
    let claimed = claim_dismiss_step(client, session, worker_id)?;
    if claimed.is_empty() {
        return Ok(QueueDismissReport::default());
    }
    let mut outcomes = Vec::with_capacity(claimed.len());
    for queued in &claimed {
        if let Err(auth_err) = verify_dismiss_with_db(client, session, deps, &queued.request)? {
            if let DismissAuthError::Worker(ref werr) = auth_err {
                if is_batch_fatal(werr) {
                    return Err(werr.clone());
                }
            }
            if let Some(code) = dismiss_auth_error_code(&auth_err) {
                let final_status = record_dismiss_queue_outcome(
                    client,
                    session,
                    worker_id,
                    &queued.request.dismiss_id,
                    Some(code),
                    None,
                )?;
                outcomes.push(QueueDismissOutcomeReport::AuthRejected {
                    dismiss_id: queued.request.dismiss_id,
                    error: auth_err,
                    final_status,
                });
            } else {
                let _ = record_dismiss_queue_outcome(
                    client,
                    session,
                    worker_id,
                    &queued.request.dismiss_id,
                    None,
                    None,
                )?;
                outcomes.push(QueueDismissOutcomeReport::ClaimReleasedTransient {
                    dismiss_id: queued.request.dismiss_id,
                    error: auth_err,
                });
            }
            continue;
        }
        let results = process_dismiss_event_list(
            client,
            session,
            deps,
            &queued.request,
            &queued.pending_event_ids,
        )?;
        let json = dismiss_item_outcomes_to_json(&results);
        let final_status = record_dismiss_queue_outcome(
            client,
            session,
            worker_id,
            &queued.request.dismiss_id,
            None,
            Some(&json),
        )?;
        outcomes.push(QueueDismissOutcomeReport::Processed {
            dismiss_id: queued.request.dismiss_id,
            final_status,
            results,
        });
    }
    Ok(QueueDismissReport {
        claimed: claimed.len(),
        outcomes,
    })
}

fn map_rel_to_dismiss_auth(err: ReleaseAuthError) -> DismissAuthError {
    match err {
        ReleaseAuthError::EmptyEventList => DismissAuthError::EmptyEventList,
        ReleaseAuthError::InvalidTimestamp => DismissAuthError::InvalidTimestamp,
        ReleaseAuthError::FutureIssuedAt => DismissAuthError::FutureIssuedAt,
        ReleaseAuthError::OwnerKeyUnavailable => DismissAuthError::OwnerKeyUnavailable,
        ReleaseAuthError::MissingActorOrCert => DismissAuthError::MissingActorOrCert,
        ReleaseAuthError::ForbiddenOrBadSignature => DismissAuthError::ForbiddenOrBadSignature,
        ReleaseAuthError::Worker(w) => DismissAuthError::Worker(w),
    }
}

fn verify_dismiss_with_db(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    request: &SignedQuarantineDismiss,
) -> Result<Result<(), DismissAuthError>, WorkerError> {
    let now_us = deps.clock.now_micros()?;
    let configured_pubs = match deps.owner_keys.trusted_owner_pubs(&session.tenant_id) {
        Ok(pubs) => pubs,
        Err(err) if is_batch_fatal(&err) => return Err(err),
        Err(err) => return Ok(Err(DismissAuthError::Worker(err))),
    };
    let (actor, certs, db_lookup) = match read_actor_and_certs(client, session, &request.actor_id)?
    {
        Ok(triple) => triple,
        Err(auth_err) => return Ok(Err(map_rel_to_dismiss_auth(auth_err))),
    };
    let owner_pubs: Vec<[u8; ED25519_PUBKEY_LEN]> = match db_lookup {
        DbOwnerKeysLookup::Authoritative(keys) => keys.into_iter().map(|k| k.pub_key).collect(),
        DbOwnerKeysLookup::NotProvisioned => configured_pubs,
    };
    if owner_pubs.is_empty() {
        return Ok(Err(DismissAuthError::OwnerKeyUnavailable));
    }
    let cert_inputs: Vec<CertificateInput<'_>> = certs.iter().map(CertMaterial::as_input).collect();
    Ok(verify_dismiss_command_with_keys(
        &session.tenant_id,
        &owner_pubs,
        &actor,
        &cert_inputs,
        now_us,
        request,
    ))
}

fn process_dismiss_event_list(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    request: &SignedQuarantineDismiss,
    target_event_ids: &[[u8; 16]],
) -> Result<Vec<EventDismissReport>, WorkerError> {
    let mut results = Vec::with_capacity(target_event_ids.len());
    for event_id in target_event_ids {
        let outcome = dismiss_one_event(client, session, deps, request, event_id)?;
        results.push(EventDismissReport {
            event_id: *event_id,
            outcome,
        });
    }
    Ok(results)
}

fn dismiss_one_event(
    client: &mut Client,
    session: &WorkerSession,
    deps: &BatchDeps<'_>,
    request: &SignedQuarantineDismiss,
    event_id: &[u8; 16],
) -> Result<EventDismissOutcome, WorkerError> {
    let now_us = deps.clock.now_micros()?;
    let mut tx = begin_worker_tx(client, session)?;
    let state = read_dismiss_state(&mut tx, event_id, now_us)?;
    match state {
        EventDismissState::AlreadyDismissed => {
            tx.commit()?;
            return Ok(EventDismissOutcome::AlreadyDismissed);
        }
        EventDismissState::NotFound => {
            tx.commit()?;
            return Ok(EventDismissOutcome::NotFound);
        }
        EventDismissState::NonDismissible => {
            tx.commit()?;
            return Ok(EventDismissOutcome::NonDismissibleReason);
        }
        EventDismissState::Expired => {
            tx.commit()?;
            return Ok(EventDismissOutcome::ExpiredBeyondTtl);
        }
        EventDismissState::AlreadyInLedger => {
            tx.commit()?;
            return Ok(EventDismissOutcome::AlreadyInLedger);
        }
        EventDismissState::Inconsistent => {
            tx.commit()?;
            return Ok(EventDismissOutcome::InvalidDatabaseState);
        }
        EventDismissState::Dismissible => {}
    }
    let tenant_id = tx.tenant_id();
    let tb: &[u8] = &tenant_id;
    let eb: &[u8] = event_id;
    let db: &[u8] = &request.dismiss_id;
    let ab: &[u8] = &request.actor_id;
    let sig_b: &[u8] = &request.owner_sig_ed25519;
    let row = match tx.transaction().query_one(
        "SELECT atago.dismiss_quarantined_delta(             encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,              encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid,              $5::bigint, $6::text, $7::bytea)",
        &[&tb, &eb, &db, &ab, &request.issued_at_micros, &request.reason, &sig_b],
    ) {
        Ok(row) => row,
        Err(pg_err) => {
            let mapped = map_pg_error(&pg_err);
            let _ = tx.rollback();
            if is_batch_fatal(&mapped) {
                return Err(mapped);
            }
            return Ok(EventDismissOutcome::InvalidDatabaseState);
        }
    };
    tx.commit()?;
    let status: String = row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    match status.as_str() {
        OUTCOME_DISMISSED => Ok(EventDismissOutcome::Dismissed),
        OUTCOME_ALREADY_DISMISSED => Ok(EventDismissOutcome::AlreadyDismissed),
        _ => Err(WorkerError::InvalidDatabaseValue),
    }
}

fn read_dismiss_state(
    tx: &mut VerifiedTx<'_>,
    event_id: &[u8; 16],
    now_micros: i64,
) -> Result<EventDismissState, WorkerError> {
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let event_bytes: &[u8] = event_id;
    let row = tx
        .transaction()
        .query_one(
            "SELECT                 (SELECT quarantine_reason FROM atago.quarantined_deltas                  WHERE tenant_id = encode($1::bytea, 'hex')::uuid                    AND event_id = encode($2::bytea, 'hex')::uuid),                 (SELECT occurred_at_us FROM atago.quarantined_deltas                  WHERE tenant_id = encode($1::bytea, 'hex')::uuid                    AND event_id = encode($2::bytea, 'hex')::uuid),                 (SELECT resolution FROM atago.quarantine_resolutions                  WHERE tenant_id = encode($1::bytea, 'hex')::uuid                    AND event_id = encode($2::bytea, 'hex')::uuid),                 EXISTS (SELECT 1 FROM atago.append_only_ledger                         WHERE tenant_id = encode($1::bytea, 'hex')::uuid                           AND event_id = encode($2::bytea, 'hex')::uuid),                 EXISTS (SELECT 1 FROM atago.quarantine_expirations                         WHERE tenant_id = encode($1::bytea, 'hex')::uuid                           AND event_id = encode($2::bytea, 'hex')::uuid)",
            &[&tenant_bytes, &event_bytes],
        )
        .map_err(|error| map_pg_error(&error))?;
    let reason: Option<String> = row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let occurred_at_us: Option<i64> = row
        .try_get(1)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let resolution: Option<String> = row
        .try_get(2)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let in_ledger: bool = row
        .try_get(3)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let in_expirations: bool = row
        .try_get(4)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    Ok(classify_dismiss_state(
        reason.as_deref(),
        occurred_at_us,
        resolution.as_deref(),
        in_ledger,
        in_expirations,
        now_micros,
    ))
}

fn classify_dismiss_state(
    reason: Option<&str>,
    occurred_at_us: Option<i64>,
    resolution: Option<&str>,
    in_ledger: bool,
    in_expirations: bool,
    now_micros: i64,
) -> EventDismissState {
    if in_ledger {
        return if resolution == Some(OUTCOME_DISMISSED) {
            EventDismissState::Inconsistent
        } else {
            EventDismissState::AlreadyInLedger
        };
    }
    if resolution == Some(OUTCOME_DISMISSED) {
        return EventDismissState::AlreadyDismissed;
    }
    if resolution.is_some() {
        return EventDismissState::Inconsistent;
    }
    if in_expirations {
        return EventDismissState::Expired;
    }
    match reason {
        None => EventDismissState::NotFound,
        Some(QUARANTINE_REASON_DUPLICATE_REVERSAL) => match occurred_at_us {
            Some(occ) if is_beyond_quarantine_ttl(occ, now_micros) => EventDismissState::Expired,
            Some(_) => EventDismissState::Dismissible,
            None => EventDismissState::Inconsistent,
        },
        Some(_) => EventDismissState::NonDismissible,
    }
}

fn claim_dismiss_step(
    client: &mut Client,
    session: &WorkerSession,
    worker_id: &str,
) -> Result<Vec<QueuedQuarantineDismiss>, WorkerError> {
    if worker_id.trim().is_empty() {
        return Err(WorkerError::InvalidWorkerId);
    }
    let stale_secs =
        i32::try_from(CLAIM_STALE_SECS).map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let mut tx = begin_worker_tx(client, session)?;
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let rows = match tx.transaction().query(
        "SELECT uuid_send(q.dismiss_id),                 uuid_send(q.actor_id),                 q.issued_at_us,                 q.reason,                 ARRAY(SELECT uuid_send(x) FROM unnest(q.event_ids) WITH ORDINALITY AS u(x, p) ORDER BY u.p),                 q.owner_sig_ed25519,                 ARRAY(SELECT uuid_send(x) FROM unnest(q.pending_event_ids) WITH ORDINALITY AS u(x, p) ORDER BY u.p)          FROM atago.worker_claim_quarantine_dismisses(             encode($1::bytea, 'hex')::uuid, $2::text, $3::integer, $4::integer) AS q",
        &[&tenant_bytes, &worker_id, &QUEUE_CLAIM_LIMIT, &stale_secs],
    ) {
        Ok(rows) => rows,
        Err(err) => {
            let _ = tx.rollback();
            return Err(map_pg_error(&err));
        }
    };
    let mut claimed = Vec::with_capacity(rows.len());
    for row in &rows {
        match decode_queued_dismiss(row) {
            Ok(item) => claimed.push(item),
            Err(err) => {
                let _ = tx.rollback();
                return Err(err);
            }
        }
    }
    tx.commit()?;
    Ok(claimed)
}

fn decode_queued_dismiss(row: &postgres::Row) -> Result<QueuedQuarantineDismiss, WorkerError> {
    let dismiss_id = decode_uuid16(row, 0)?;
    let actor_id = decode_uuid16(row, 1)?;
    let issued_at_micros: i64 = row
        .try_get(2)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let reason: String = row
        .try_get(3)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let raw_event_ids: Vec<Vec<u8>> = row
        .try_get(4)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let raw_sig: Vec<u8> = row
        .try_get(5)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let raw_pending_ids: Vec<Vec<u8>> = row
        .try_get(6)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    if raw_event_ids.is_empty() {
        return Err(WorkerError::InvalidDatabaseValue);
    }
    let mut event_ids = Vec::with_capacity(raw_event_ids.len());
    for raw in raw_event_ids {
        event_ids.push(<[u8; 16]>::try_from(raw).map_err(|_| WorkerError::InvalidDatabaseValue)?);
    }
    let owner_sig_ed25519 = <[u8; ED25519_SIG_LEN]>::try_from(raw_sig)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    let mut pending_event_ids = Vec::with_capacity(raw_pending_ids.len());
    for raw in raw_pending_ids {
        pending_event_ids
            .push(<[u8; 16]>::try_from(raw).map_err(|_| WorkerError::InvalidDatabaseValue)?);
    }
    Ok(QueuedQuarantineDismiss {
        request: SignedQuarantineDismiss {
            dismiss_id,
            actor_id,
            issued_at_micros,
            reason,
            event_ids,
            owner_sig_ed25519,
        },
        pending_event_ids,
    })
}

fn record_dismiss_queue_outcome(
    client: &mut Client,
    session: &WorkerSession,
    worker_id: &str,
    dismiss_id: &[u8; 16],
    auth_error: Option<&str>,
    item_outcomes_json: Option<&str>,
) -> Result<QueueRequestStatus, WorkerError> {
    if worker_id.trim().is_empty() {
        return Err(WorkerError::InvalidWorkerId);
    }
    let mut tx = begin_worker_tx(client, session)?;
    let tenant_id = tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let dismiss_bytes: &[u8] = dismiss_id;
    let row = match tx.transaction().query_one(
        "SELECT atago.worker_record_quarantine_dismiss_outcome(             encode($1::bytea, 'hex')::uuid,              encode($2::bytea, 'hex')::uuid,              $3::text,              $4::text,              $5::text::jsonb)",
        &[&tenant_bytes, &dismiss_bytes, &worker_id, &auth_error, &item_outcomes_json],
    ) {
        Ok(row) => row,
        Err(err) => {
            let _ = tx.rollback();
            return Err(map_pg_error(&err));
        }
    };
    tx.commit()?;
    let status: String = row
        .try_get(0)
        .map_err(|_| WorkerError::InvalidDatabaseValue)?;
    parse_queue_request_status(&status).ok_or(WorkerError::InvalidDatabaseValue)
}

#[cfg(test)]
mod tests {
    use super::*;
    use atago_core::cbor::{encode, CborValue};
    use atago_core::constants::{
        DIRECTION_CREDIT, DIRECTION_DEBIT, KEY_ACCOUNT_CODE, KEY_ACTOR_ID, KEY_AMOUNT_MINOR,
        KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, MIN_SCHEMA_VERSION,
    };
    use atago_core::payload::encode_validated_payload;
    use atago_core::type_registry::{StepUpPolicy, TimePolicy};

    fn dummy_inbox(payload: Vec<u8>) -> InboxRow {
        InboxRow {
            tenant_id: [0x11; 16],
            event_id: [0x22; 16],
            device_id: [0x33; 16],
            prev_hash: [0x00; 32],
            occurred_at_us: 1_750_000_000_000_000,
            payload,
            sig_ed25519: [0x44; 64],
            sig_mldsa65: vec![0x55; 3309],
            sig_actor_ed25519: [0x66; 64],
            approver_actor_id: None,
            sig_approver_ed25519: None,
        }
    }

    #[test]
    fn item_outcomes_to_json_covers_all_statuses_and_reject_code() {
        let ev1 = [0x01; 16];
        let ev2 = [0x02; 16];
        let ev3 = [0x03; 16];
        let reports = vec![
            EventReleaseReport {
                event_id: ev1,
                outcome: EventReleaseOutcome::Released {
                    replayed_pending: Vec::new(),
                    reprocess_error: None,
                },
            },
            EventReleaseReport {
                event_id: ev2,
                outcome: EventReleaseOutcome::DeferredLimitExceeded,
            },
            EventReleaseReport {
                event_id: ev3,
                outcome: EventReleaseOutcome::RevalidationRejected(RejectCode::ForbiddenCapability),
            },
        ];
        let json = item_outcomes_to_json(&reports);
        assert!(json.contains("\"event_id\":\"01010101-0101-0101-0101-010101010101\""));
        assert!(json.contains("\"status\":\"RELEASED\""));
        assert!(json.contains("\"status\":\"DEFERRED_LIMIT_EXCEEDED\""));
        assert!(json.contains(
            "\"status\":\"REVALIDATION_REJECTED\",\"reject_code\":\"FORBIDDEN_CAPABILITY\""
        ));
        assert!(!json.contains("\"status\":\"RELEASED\",\"reject_code\""));
    }

    #[test]
    fn release_auth_error_code_splits_permanent_and_transient() {
        assert_eq!(
            release_auth_error_code(&ReleaseAuthError::ForbiddenOrBadSignature),
            Some("FORBIDDEN_OR_BAD_SIGNATURE")
        );
        assert_eq!(
            release_auth_error_code(&ReleaseAuthError::FutureIssuedAt),
            Some("FUTURE_ISSUED_AT")
        );
        assert_eq!(
            release_auth_error_code(&ReleaseAuthError::OwnerKeyUnavailable),
            None
        );
        assert_eq!(
            release_auth_error_code(&ReleaseAuthError::Worker(WorkerError::InvalidDatabaseValue)),
            None
        );
    }

    #[test]
    fn extract_rows_for_release_enforces_required_vs_forbidden(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut reg = TypeRegistry::new();
        reg.register_with_all_policies(
            "sale",
            &[1],
            StepUpPolicy::NotRequired,
            TimePolicy::OfflinePos,
            JournalPolicy::Required,
        )?;
        reg.register_with_all_policies(
            "catalog_item",
            &[1],
            StepUpPolicy::NotRequired,
            TimePolicy::StrictLww,
            JournalPolicy::Forbidden,
        )?;

        let actor = [0xAA; 16];
        let entries = CborValue::MapList(vec![
            vec![
                (KEY_ENTRY_ID, CborValue::Bytes(&[0x01; 16])),
                (KEY_ACCOUNT_CODE, CborValue::Text("CASH")),
                (KEY_DIRECTION, CborValue::Text(DIRECTION_DEBIT)),
                (KEY_AMOUNT_MINOR, CborValue::Uint(100)),
            ],
            vec![
                (KEY_ENTRY_ID, CborValue::Bytes(&[0x02; 16])),
                (KEY_ACCOUNT_CODE, CborValue::Text("REV")),
                (KEY_DIRECTION, CborValue::Text(DIRECTION_CREDIT)),
                (KEY_AMOUNT_MINOR, CborValue::Uint(100)),
            ],
        ]);
        let body_req = encode(&CborValue::Map(vec![
            (KEY_ACTOR_ID, CborValue::Bytes(&actor)),
            (KEY_ENTRIES, entries),
        ]))?;
        let payload_req = encode_validated_payload(
            MIN_SCHEMA_VERSION,
            "sale",
            &body_req,
            &ActorId::from_bytes(actor),
        )?;
        let (rows_req, pol_req) = extract_rows_for_release(&dummy_inbox(payload_req), &reg)?;
        assert_eq!(rows_req.len(), 2);
        assert_eq!(pol_req, JournalPolicy::Required);

        let body_forb = encode(&CborValue::Map(vec![(
            KEY_ACTOR_ID,
            CborValue::Bytes(&actor),
        )]))?;
        let payload_forb = encode_validated_payload(
            MIN_SCHEMA_VERSION,
            "catalog_item",
            &body_forb,
            &ActorId::from_bytes(actor),
        )?;
        let (rows_forb, pol_forb) = extract_rows_for_release(&dummy_inbox(payload_forb), &reg)?;
        assert!(rows_forb.is_empty());
        assert_eq!(pol_forb, JournalPolicy::Forbidden);

        let payload_bad_forb = encode_validated_payload(
            MIN_SCHEMA_VERSION,
            "catalog_item",
            &body_req,
            &ActorId::from_bytes(actor),
        )?;
        assert_eq!(
            extract_rows_for_release(&dummy_inbox(payload_bad_forb), &reg),
            Err(WorkerError::AdmissionInconsistent)
        );
        Ok(())
    }

    #[test]
    fn classify_state_blocks_release_at_exact_90d_ttl_from_occurred_at() {
        let occ = 1_000_000_000_000_i64;
        let ttl = atago_core::constants::QUARANTINE_TTL_MICROS;
        assert_eq!(
            classify_state(
                Some(QUARANTINE_REASON_OFFLINE_WINDOW),
                Some(occ),
                None,
                false,
                false,
                occ + ttl - 1,
            ),
            EventQuarantineState::Releasable
        );
        assert_eq!(
            classify_state(
                Some(QUARANTINE_REASON_OFFLINE_WINDOW),
                Some(occ),
                None,
                false,
                false,
                occ + ttl,
            ),
            EventQuarantineState::Expired
        );
        assert_eq!(
            classify_state(
                Some(QUARANTINE_REASON_CLOCK_ROLLBACK),
                Some(occ),
                None,
                false,
                true,
                occ + 1,
            ),
            EventQuarantineState::Expired
        );
        assert_eq!(
            classify_state(
                Some(QUARANTINE_REASON_DEVICE),
                Some(occ),
                None,
                false,
                false,
                occ + ttl - 1,
            ),
            EventQuarantineState::Releasable
        );
        assert_eq!(
            classify_state(
                Some(QUARANTINE_REASON_DEVICE),
                Some(occ),
                None,
                false,
                false,
                occ + ttl,
            ),
            EventQuarantineState::Expired
        );
        assert_eq!(
            classify_state(
                Some(QUARANTINE_REASON_OFFLINE_WINDOW),
                Some(occ),
                Some("DISMISSED"),
                false,
                false,
                occ + 1,
            ),
            EventQuarantineState::NonReleasable
        );
        assert_eq!(
            classify_state(
                Some(QUARANTINE_REASON_OFFLINE_WINDOW),
                Some(occ),
                Some("RELEASED"),
                true,
                false,
                occ + 1,
            ),
            EventQuarantineState::AlreadyReleased
        );
        assert_eq!(
            classify_state(
                Some(QUARANTINE_REASON_OFFLINE_WINDOW),
                Some(occ),
                Some("DISMISSED"),
                true,
                false,
                occ + 1,
            ),
            EventQuarantineState::Inconsistent
        );
    }

    #[test]
    fn dismiss_item_outcomes_and_auth_codes_match_migration_0028() {
        let json = dismiss_item_outcomes_to_json(&[
            EventDismissReport {
                event_id: [0x01; 16],
                outcome: EventDismissOutcome::Dismissed,
            },
            EventDismissReport {
                event_id: [0x02; 16],
                outcome: EventDismissOutcome::ExpiredBeyondTtl,
            },
        ]);
        assert!(json.contains("\"status\":\"DISMISSED\""));
        assert!(json.contains("\"status\":\"QUARANTINE_EXPIRED\""));
        assert_eq!(
            dismiss_auth_error_code(&DismissAuthError::NonDismissibleReason),
            Some("NON_DISMISSIBLE_REASON")
        );
        assert_eq!(
            dismiss_auth_error_code(&DismissAuthError::OwnerKeyUnavailable),
            None
        );
    }
}
