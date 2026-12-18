//! Encrypted local `onboarding_steps` persistence: staged opening-balance migration progress
//! (`Sell First, Reconcile Later`, `RFC 12B-5 P2`). A `DONE` step is final and idempotent.

use atago_core::constants::UUID_LEN;
use atago_core::error::DomainError;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

use crate::local_ids::opt_blob_to_id;
use crate::{map_statement_error, LocalDb};

const NIL_ID: [u8; UUID_LEN] = [0u8; UUID_LEN];
const STATUS_PENDING: &str = "PENDING";
const STATUS_DONE: &str = "DONE";

/// The four opening-balance stages, in their natural order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OnboardingStepKind {
    OpeningCash,
    InitialStock,
    OpeningAr,
    OpeningAp,
}

impl OnboardingStepKind {
    /// Every stage in migration order.
    pub const ALL: [Self; 4] = [
        Self::OpeningCash,
        Self::InitialStock,
        Self::OpeningAr,
        Self::OpeningAp,
    ];

    fn as_db_str(self) -> &'static str {
        match self {
            Self::OpeningCash => "OPENING_CASH",
            Self::InitialStock => "INITIAL_STOCK",
            Self::OpeningAr => "OPENING_AR",
            Self::OpeningAp => "OPENING_AP",
        }
    }

    fn from_db_str(raw: &str) -> Result<Self, DomainError> {
        Self::ALL
            .into_iter()
            .find(|step| step.as_db_str() == raw)
            .ok_or(DomainError::DatabaseCorrupt)
    }
}

/// Progress of one stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnboardingStepStatus {
    Pending,
    Done,
}

impl OnboardingStepStatus {
    fn as_db_str(self) -> &'static str {
        match self {
            Self::Pending => STATUS_PENDING,
            Self::Done => STATUS_DONE,
        }
    }

    fn from_db_str(raw: &str) -> Result<Self, DomainError> {
        match raw {
            STATUS_PENDING => Ok(Self::Pending),
            STATUS_DONE => Ok(Self::Done),
            _ => Err(DomainError::DatabaseCorrupt),
        }
    }
}

/// Input for recording progress of one stage; `draft_id` is optional (manual entry has no draft).
pub struct OnboardingStepInput<'a> {
    pub tenant_id: &'a [u8; UUID_LEN],
    pub step: OnboardingStepKind,
    pub status: OnboardingStepStatus,
    pub draft_id: Option<[u8; UUID_LEN]>,
    pub updated_at_micros: i64,
}

/// One stored stage row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredOnboardingStep {
    pub step: OnboardingStepKind,
    pub status: OnboardingStepStatus,
    pub draft_id: Option<[u8; UUID_LEN]>,
    pub updated_at_micros: i64,
}

/// Whether a progress write changed anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnboardingMarkOutcome {
    Applied,
    AlreadyDone,
}

/// Records progress of one stage; once `DONE`, later writes are ignored (`AlreadyDone`).
pub(crate) fn upsert_onboarding_step(
    db: &mut LocalDb,
    input: &OnboardingStepInput<'_>,
) -> Result<OnboardingMarkOutcome, DomainError> {
    if input.draft_id == Some(NIL_ID) || input.updated_at_micros < 0 {
        return Err(DomainError::InvalidPosPayload);
    }
    let tx = db
        .conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_statement_error)?;
    if current_status(&tx, input)?.as_deref() == Some(STATUS_DONE) {
        return Ok(OnboardingMarkOutcome::AlreadyDone);
    }
    write_step(&tx, input)?;
    tx.commit().map_err(map_statement_error)?;
    Ok(OnboardingMarkOutcome::Applied)
}

fn current_status(
    conn: &Connection,
    input: &OnboardingStepInput<'_>,
) -> Result<Option<String>, DomainError> {
    conn.query_row(
        "SELECT status FROM onboarding_steps WHERE tenant_id = ?1 AND step = ?2",
        params![input.tenant_id.as_slice(), input.step.as_db_str()],
        |r| r.get(0),
    )
    .optional()
    .map_err(map_statement_error)
}

fn write_step(conn: &Connection, input: &OnboardingStepInput<'_>) -> Result<(), DomainError> {
    conn.execute(
        "INSERT INTO onboarding_steps (tenant_id, step, status, draft_id, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(tenant_id, step) DO UPDATE SET
            status = excluded.status,
            draft_id = excluded.draft_id,
            updated_at = excluded.updated_at",
        params![
            input.tenant_id.as_slice(),
            input.step.as_db_str(),
            input.status.as_db_str(),
            input.draft_id.as_ref().map(|id| id.as_slice()),
            input.updated_at_micros,
        ],
    )
    .map_err(map_statement_error)?;
    Ok(())
}

/// Lists the recorded stages of `tenant_id` in migration order (at most four rows).
pub(crate) fn list_onboarding_steps(
    db: &LocalDb,
    tenant_id: &[u8; UUID_LEN],
) -> Result<Vec<StoredOnboardingStep>, DomainError> {
    let mut stmt = db
        .conn
        .prepare(
            "SELECT step, status, draft_id, updated_at FROM onboarding_steps WHERE tenant_id = ?1",
        )
        .map_err(map_statement_error)?;
    let rows = stmt
        .query_map(params![tenant_id.as_slice()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<Vec<u8>>>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })
        .map_err(map_statement_error)?;
    let mut out = Vec::with_capacity(OnboardingStepKind::ALL.len());
    for raw in rows {
        let (step, status, draft, updated) = raw.map_err(map_statement_error)?;
        out.push(StoredOnboardingStep {
            step: OnboardingStepKind::from_db_str(&step)?,
            status: OnboardingStepStatus::from_db_str(&status)?,
            draft_id: opt_blob_to_id(draft)?,
            updated_at_micros: updated,
        });
    }
    out.sort_by_key(|stored| stored.step);
    Ok(out)
}
