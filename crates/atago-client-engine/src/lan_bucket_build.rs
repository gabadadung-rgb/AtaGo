//! Builds LAN bucket hashes from local and peer events (ADR-0142 decisions 6 and 7, RFC 4.3).
//!
//! Rows are streamed from the database in time order, so one bucket is finished before the next
//! starts and only the current bucket's `(event_id, sig_digest)` pairs live in memory. Every row's
//! stored time and event id must equal the envelope's own values, otherwise the build fails closed.
//! The caller must not expose this to the network without the window and per-bucket limits below.

use crate::lan_bucket::{
    bucket_hash, bucket_id_for, BucketEntry, LanBucketError, LAN_BUCKET_SPAN_MICROS,
};
use crate::peer_envelope::{parse_peer_envelope, PeerEnvelopeError};
use atago_core::constants::{HASH_LEN, MAX_OFFLINE_NORMAL_AGE_MICROS};
use atago_core::error::DomainError;
use atago_core::signer::{ActorSignerPort, DeviceMldsaSignerPort};
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::lan_bucket_rows::{LanBucketRow, LanBucketRowsError};
use std::fmt;

/// Peak events per hour the product must handle (owner decision, ADR-0142 decision 7).
pub const LAN_PEAK_EVENTS_PER_HOUR: usize = 500;

/// Headroom over the peak for non-sale events and several cashiers at once.
pub const LAN_BUCKET_SAFETY_FACTOR: usize = 20;

/// Largest number of events accepted inside one hour bucket.
pub const LAN_BUCKET_MAX_EVENTS: usize = LAN_PEAK_EVENTS_PER_HOUR * LAN_BUCKET_SAFETY_FACTOR;

/// Widest window in buckets: the maximum offline age in hours, plus one partial hour.
pub const LAN_BUCKET_MAX_WINDOW_BUCKETS: i64 =
    MAX_OFFLINE_NORMAL_AGE_MICROS / LAN_BUCKET_SPAN_MICROS + 1;

/// Fingerprint of one non-empty hour bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanBucketDigest {
    pub bucket_id: i64,
    pub hash: [u8; HASH_LEN],
}

/// Structured failures (fail-closed): no partial result is ever returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LanBucketBuildError {
    InvalidRange,
    WindowTooWide,
    BucketTooLarge,
    OutOfOrder,
    EnvelopeMismatch,
    Envelope(PeerEnvelopeError),
    Bucket(LanBucketError),
    Store(DomainError),
}

impl fmt::Display for LanBucketBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::InvalidRange | Self::WindowTooWide => {
                "Rentang waktu sinkronisasi LAN belum bisa dipakai. Pilih rentang yang lebih pendek."
            }
            Self::Store(_) => {
                "Data lokal belum bisa dibaca untuk sinkronisasi LAN saat ini. Buka kunci perangkat lalu coba lagi."
            }
            Self::BucketTooLarge
            | Self::OutOfOrder
            | Self::EnvelopeMismatch
            | Self::Envelope(_)
            | Self::Bucket(_) => {
                "Ada data yang perlu diperiksa sebelum sinkronisasi LAN dilanjutkan."
            }
        };
        f.write_str(text)
    }
}

impl std::error::Error for LanBucketBuildError {}

/// Converts a bucket range (both ends inclusive) into `[from_us, to_us_exclusive)`.
pub fn window_bounds(
    first_bucket: i64,
    last_bucket: i64,
) -> Result<(i64, i64), LanBucketBuildError> {
    if first_bucket < 0 || last_bucket < first_bucket {
        return Err(LanBucketBuildError::InvalidRange);
    }
    let count = last_bucket
        .checked_sub(first_bucket)
        .and_then(|span| span.checked_add(1))
        .ok_or(LanBucketBuildError::InvalidRange)?;
    if count > LAN_BUCKET_MAX_WINDOW_BUCKETS {
        return Err(LanBucketBuildError::WindowTooWide);
    }
    let from = first_bucket
        .checked_mul(LAN_BUCKET_SPAN_MICROS)
        .ok_or(LanBucketBuildError::InvalidRange)?;
    let to = last_bucket
        .checked_add(1)
        .and_then(|next| next.checked_mul(LAN_BUCKET_SPAN_MICROS))
        .ok_or(LanBucketBuildError::InvalidRange)?;
    Ok((from, to))
}

/// Folds time-ordered entries into one digest per bucket, holding only the current bucket.
#[derive(Debug)]
pub struct BucketAccumulator {
    max_entries: usize,
    current_id: Option<i64>,
    entries: Vec<BucketEntry>,
    done: Vec<LanBucketDigest>,
}

impl BucketAccumulator {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            current_id: None,
            entries: Vec::new(),
            done: Vec::new(),
        }
    }

    /// Adds one entry. Bucket ids must never decrease.
    pub fn push(&mut self, bucket_id: i64, entry: BucketEntry) -> Result<(), LanBucketBuildError> {
        match self.current_id {
            Some(current) if current == bucket_id => {}
            Some(current) if bucket_id < current => return Err(LanBucketBuildError::OutOfOrder),
            _ => {
                self.flush()?;
                self.current_id = Some(bucket_id);
            }
        }
        if self.entries.len() >= self.max_entries {
            return Err(LanBucketBuildError::BucketTooLarge);
        }
        self.entries.push(entry);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), LanBucketBuildError> {
        if let Some(bucket_id) = self.current_id.take() {
            let hash =
                bucket_hash(bucket_id, &self.entries).map_err(LanBucketBuildError::Bucket)?;
            self.done.push(LanBucketDigest { bucket_id, hash });
            self.entries.clear();
        }
        Ok(())
    }

    /// Closes the last bucket and returns all digests in ascending bucket order.
    pub fn finish(mut self) -> Result<Vec<LanBucketDigest>, LanBucketBuildError> {
        self.flush()?;
        Ok(self.done)
    }
}

fn row_entry(row: &LanBucketRow<'_>) -> Result<(i64, BucketEntry), LanBucketBuildError> {
    let fields = parse_peer_envelope(row.envelope_cbor).map_err(LanBucketBuildError::Envelope)?;
    if fields.occurred_at_us != row.occurred_at_us || fields.event_id != row.event_id {
        return Err(LanBucketBuildError::EnvelopeMismatch);
    }
    let bucket_id = bucket_id_for(fields.occurred_at_us).map_err(LanBucketBuildError::Bucket)?;
    Ok((
        bucket_id,
        BucketEntry {
            event_id: fields.event_id,
            sig_digest: fields.sig_digest,
        },
    ))
}

/// Hash of every non-empty bucket in `[first_bucket, last_bucket]`, ascending by bucket id.
pub fn build_lan_buckets<A: ActorSignerPort, M: DeviceMldsaSignerPort>(
    guard: &GuardedDb<A, M>,
    first_bucket: i64,
    last_bucket: i64,
) -> Result<Vec<LanBucketDigest>, LanBucketBuildError> {
    let (from_us, to_us_exclusive) = window_bounds(first_bucket, last_bucket)?;
    let mut acc = BucketAccumulator::new(LAN_BUCKET_MAX_EVENTS);
    guard
        .for_each_lan_bucket_row(from_us, to_us_exclusive, |row| {
            let (bucket_id, entry) = row_entry(&row)?;
            acc.push(bucket_id, entry)
        })
        .map_err(|error| match error {
            LanBucketRowsError::Database(inner) => LanBucketBuildError::Store(inner),
            LanBucketRowsError::Visitor(inner) => inner,
        })?;
    acc.finish()
}
