//! Streams the rows that feed LAN bucket hashes (ADR-0142 decision 6, RFC section 4.3).
//!
//! Local events count only while their outbox status is `Pending`, `Sent`, or `Acked`;
//! `Rejected`, `Superseded`, and `NeedsRecovery` never enter a fingerprint. Every peer row counts.
//! Rows are handed to the visitor one at a time and are never accumulated here, so memory stays
//! constant for any window. The caller bounds the window and any per-bucket limits.

use crate::recovery::OutboxStatus;
use crate::{map_statement_error, LocalDb};
use atago_core::error::DomainError;
use atago_core::ids::EventId;
use rusqlite::{params, Row};
use std::fmt;

const ORIGIN_LOCAL: i64 = 0;
const ORIGIN_PEER: i64 = 1;

const COL_ORIGIN: usize = 0;
const COL_EVENT_ID: usize = 1;
const COL_AT: usize = 2;
const COL_ENVELOPE: usize = 3;
const COL_STATUS: usize = 4;

const SQL_WINDOW_ROWS: &str = "
    SELECT 0, le.event_id, le.created_at, le.cbor, so.status
    FROM local_events le
    LEFT JOIN sync_outbox so ON so.event_id = le.event_id
    WHERE le.created_at >= ?1 AND le.created_at < ?2
    UNION ALL
    SELECT 1, pe.event_id, pe.occurred_at, pe.envelope_cbor, NULL
    FROM peer_replicated_events pe
    WHERE pe.occurred_at >= ?1 AND pe.occurred_at < ?2
    ORDER BY 3 ASC, 2 ASC
";

/// Which table a streamed row came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanBucketOrigin {
    Local,
    Peer,
}

/// One row handed to the visitor. `occurred_at_us` is the stored time column; the caller checks
/// it against the envelope.
#[derive(Debug, Clone, Copy)]
pub struct LanBucketRow<'a> {
    pub origin: LanBucketOrigin,
    pub event_id: EventId,
    pub occurred_at_us: i64,
    pub envelope_cbor: &'a [u8],
}

/// Failure of the stream: either the database, or the visitor that asked to stop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LanBucketRowsError<E> {
    Database(DomainError),
    Visitor(E),
}

impl<E> fmt::Display for LanBucketRowsError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Database(_) => "Data lokal belum bisa dibaca untuk sinkronisasi LAN saat ini.",
            Self::Visitor(_) => {
                "Pembacaan data sinkronisasi LAN dihentikan karena ada data yang perlu diperiksa."
            }
        };
        f.write_str(text)
    }
}

impl<E: fmt::Debug> std::error::Error for LanBucketRowsError<E> {}

fn db_err<E>(error: rusqlite::Error) -> LanBucketRowsError<E> {
    LanBucketRowsError::Database(map_statement_error(error))
}

fn counts_local(status: Option<i64>) -> Result<bool, DomainError> {
    let raw = status.ok_or(DomainError::DatabaseCorrupt)?;
    Ok(matches!(
        OutboxStatus::from_i64(raw)?,
        OutboxStatus::Pending | OutboxStatus::Sent | OutboxStatus::Acked
    ))
}

fn blob_at<'r>(row: &'r Row<'_>, index: usize) -> Result<&'r [u8], DomainError> {
    row.get_ref(index)
        .map_err(map_statement_error)?
        .as_blob()
        .map_err(|_| DomainError::DatabaseCorrupt)
}

fn decode_row<'r>(row: &'r Row<'_>) -> Result<Option<LanBucketRow<'r>>, DomainError> {
    let origin_raw: i64 = row.get(COL_ORIGIN).map_err(map_statement_error)?;
    let origin = match origin_raw {
        ORIGIN_LOCAL => {
            let status: Option<i64> = row.get(COL_STATUS).map_err(map_statement_error)?;
            if !counts_local(status)? {
                return Ok(None);
            }
            LanBucketOrigin::Local
        }
        ORIGIN_PEER => LanBucketOrigin::Peer,
        _ => return Err(DomainError::DatabaseCorrupt),
    };
    let event_id = EventId::try_from_slice(blob_at(row, COL_EVENT_ID)?)
        .map_err(|_| DomainError::DatabaseCorrupt)?;
    let envelope_cbor = blob_at(row, COL_ENVELOPE)?;
    crate::hpp_guard::validate_zero_hpp_envelope_bytes(envelope_cbor)?;
    Ok(Some(LanBucketRow {
        origin,
        event_id,
        occurred_at_us: row.get(COL_AT).map_err(map_statement_error)?,
        envelope_cbor,
    }))
}

pub(crate) fn for_each_lan_bucket_row<E>(
    db: &LocalDb,
    from_us: i64,
    to_us_exclusive: i64,
    mut visit: impl FnMut(LanBucketRow<'_>) -> Result<(), E>,
) -> Result<(), LanBucketRowsError<E>> {
    if from_us < 0 || to_us_exclusive <= from_us {
        return Err(LanBucketRowsError::Database(DomainError::InvalidTimestamp));
    }
    let mut stmt = db.conn.prepare(SQL_WINDOW_ROWS).map_err(db_err)?;
    let mut rows = stmt
        .query(params![from_us, to_us_exclusive])
        .map_err(db_err)?;
    while let Some(row) = rows.next().map_err(db_err)? {
        if let Some(item) = decode_row(row).map_err(LanBucketRowsError::Database)? {
            visit(item).map_err(LanBucketRowsError::Visitor)?;
        }
    }
    Ok(())
}
