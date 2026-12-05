//! Merkle-bucket delta synchronisation over a roster-verified `LanSession` (`ADR-0144` §2.8).
//!
//! Lockstep after the roster gossip:
//! 1. both sides exchange `LanBucketSummary` (full duplex);
//! 2. both sides exchange `LanBucketRequest` for the buckets whose digest differs;
//! 3. the device with the smaller `device_id` serves the peer's request first (batch, then ack),
//!    then the roles swap. A batch never exceeds `LAN_MAX_BATCH_EVENTS` envelopes.
//!
//! The store behind [`LanSyncStore`] owns every cryptographic check: each received envelope goes
//! through it before anything is stored or any clock moves. This module only enforces session
//! order, the 169-bucket window, and request/ack accounting.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atago_core::ids::{DeviceId, EventId};

use crate::constants::LAN_MAX_BATCH_EVENTS;
use crate::lan_bucket::LAN_BUCKET_SPAN_MICROS;
use crate::lan_bucket_build::{
    LanBucketDigest, LAN_BUCKET_MAX_EVENTS, LAN_BUCKET_MAX_WINDOW_BUCKETS,
};
use crate::lan_frames::{
    decode_ack, decode_bucket_request, decode_bucket_summary, decode_envelope_batch, decode_error,
    encode_ack, encode_bucket_request, encode_bucket_summary, encode_envelope_batch, encode_error,
    LanAck, LanBucketRequest, LanBucketSummary, LanEnvelopeBatch, LanError, LanErrorCode,
    LanFrameError,
};
use crate::lan_transport::{LanFrame, LanFrameKind, LanSession, LanTransportError};

#[derive(Debug, Clone, PartialEq)]
pub struct LanEnvelopeCursor {
    pub occurred_at_us: i64,
    pub event_id: EventId,
}

#[derive(Debug, Clone)]
pub struct LanEnvelopePageRequest {
    pub bucket_id: i64,
    /// Events of this device are never sent back to it.
    pub exclude_device: DeviceId,
    pub after: Option<LanEnvelopeCursor>,
    pub limit: usize,
}

#[derive(Debug, Clone)]
pub struct LanOutgoingEnvelope {
    pub cursor: LanEnvelopeCursor,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct LanEnvelopePage {
    pub items: Vec<LanOutgoingEnvelope>,
    /// True when no envelope remains after `items` in this bucket.
    pub exhausted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LanEnvelopeMeta {
    pub event_id: EventId,
    pub device_id: DeviceId,
    pub bucket_id: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanIngestOutcome {
    Inserted,
    AlreadyPresent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanIngestRejection {
    /// This envelope is refused; the session continues.
    Envelope,
    /// The store cannot continue safely; the session is closed.
    SessionFatal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanSyncStoreError {
    Unavailable,
    /// One hour bucket holds more events than the local valve allows.
    BucketTooLarge,
}

impl fmt::Display for LanSyncStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Unavailable => "Data lokal belum bisa dibaca untuk sinkronisasi LAN saat ini.",
            Self::BucketTooLarge => {
                "Satu jam terakhir memuat terlalu banyak event untuk dibandingkan lewat LAN."
            }
        };
        f.write_str(text)
    }
}

impl std::error::Error for LanSyncStoreError {}

impl From<crate::lan_bucket_build::LanBucketBuildError> for LanSyncStoreError {
    fn from(error: crate::lan_bucket_build::LanBucketBuildError) -> Self {
        use crate::lan_bucket_build::LanBucketBuildError as Build;
        match error {
            Build::BucketTooLarge => Self::BucketTooLarge,
            Build::InvalidRange
            | Build::WindowTooWide
            | Build::OutOfOrder
            | Build::EnvelopeMismatch
            | Build::Envelope(_)
            | Build::Bucket(_)
            | Build::Store(_) => Self::Unavailable,
        }
    }
}

/// Storage side of the sync: reads fingerprints and envelopes, and verifies then stores peers'.
pub trait LanSyncStore {
    fn bucket_digests(
        &mut self,
        first_bucket: i64,
        last_bucket: i64,
    ) -> Result<Vec<LanBucketDigest>, LanSyncStoreError>;

    fn envelope_page(
        &mut self,
        request: &LanEnvelopePageRequest,
    ) -> Result<LanEnvelopePage, LanSyncStoreError>;

    /// Cheap structural read (ids and time) used to check the envelope was requested.
    fn describe_envelope(&self, envelope: &[u8]) -> Result<LanEnvelopeMeta, LanIngestRejection>;

    /// Full verification, then storage. Nothing is stored or advanced on rejection.
    fn ingest_envelope(&mut self, envelope: &[u8]) -> Result<LanIngestOutcome, LanIngestRejection>;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LanSyncReport {
    pub inserted: usize,
    pub already_present: usize,
    pub rejected: usize,
    pub sent: usize,
    pub rejected_by_peer: usize,
    pub batches_received: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LanSyncError {
    RosterNotExchanged,
    InvalidClock,
    ProtocolViolation,
    IngestFatal,
    PeerReported(LanErrorCode),
    Store(LanSyncStoreError),
    Transport(LanTransportError),
    Frame(LanFrameError),
}

impl fmt::Display for LanSyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::RosterNotExchanged => {
                "Daftar perangkat toko belum dipertukarkan. Sinkronisasi LAN ditunda."
            }
            Self::InvalidClock => "Jam perangkat belum bisa dipakai untuk sinkronisasi LAN.",
            Self::ProtocolViolation | Self::PeerReported(_) | Self::Frame(_) => {
                "Sinkronisasi LAN dihentikan karena urutan pesan tidak sesuai."
            }
            Self::Store(LanSyncStoreError::BucketTooLarge) => {
                "Satu jam terakhir memuat terlalu banyak event untuk dibandingkan lewat LAN. Sinkronisasi LAN ditunda."
            }
            Self::IngestFatal | Self::Store(_) => {
                "Data lokal belum bisa diproses untuk sinkronisasi LAN. Buka kunci perangkat lalu coba lagi."
            }
            Self::Transport(_) => "Sambungan LAN terputus. Sinkronisasi dapat diulang nanti.",
        };
        f.write_str(text)
    }
}

impl std::error::Error for LanSyncError {}

/// Internal failure: the public error plus the coarse code to tell the peer, if any.
struct Failure {
    error: LanSyncError,
    notify: Option<LanErrorCode>,
}

impl Failure {
    fn violation(code: LanErrorCode) -> Self {
        Self {
            error: LanSyncError::ProtocolViolation,
            notify: Some(code),
        }
    }

    fn fatal() -> Self {
        Self {
            error: LanSyncError::IngestFatal,
            notify: Some(LanErrorCode::Internal),
        }
    }

    fn store_fault() -> Self {
        Self::from(LanSyncStoreError::Unavailable)
    }

    fn encode(error: LanFrameError) -> Self {
        Self {
            error: LanSyncError::Frame(error),
            notify: Some(LanErrorCode::Internal),
        }
    }

    fn bad_body(_: LanFrameError) -> Self {
        Self::violation(LanErrorCode::InvalidFrame)
    }
}

impl From<LanTransportError> for Failure {
    fn from(error: LanTransportError) -> Self {
        Self {
            error: LanSyncError::Transport(error),
            notify: None,
        }
    }
}

impl From<LanSyncStoreError> for Failure {
    fn from(error: LanSyncStoreError) -> Self {
        Self {
            error: LanSyncError::Store(error),
            notify: Some(LanErrorCode::Internal),
        }
    }
}

/// Hour buckets a peer may mention: the maximum offline age (`ADR-0142` decision 7).
#[derive(Debug, Clone, Copy)]
struct Window {
    first: i64,
    last: i64,
}

impl Window {
    fn at(now_us: i64) -> Option<Self> {
        if now_us < 0 {
            return None;
        }
        let last = now_us / LAN_BUCKET_SPAN_MICROS;
        let first = last
            .saturating_sub(LAN_BUCKET_MAX_WINDOW_BUCKETS - 1)
            .max(0);
        Some(Self { first, last })
    }

    fn contains(&self, bucket_id: i64) -> bool {
        (self.first..=self.last).contains(&bucket_id)
    }
}

/// Runs one delta-sync round. Any failure closes the session (fail-closed).
pub async fn run_lan_bucket_sync<S: LanSyncStore>(
    session: &mut LanSession,
    store: &mut S,
    local_device: DeviceId,
    now_us: i64,
) -> Result<LanSyncReport, LanSyncError> {
    if let Some(error) = session_blocker(session) {
        let _ = session.abort().await;
        return Err(error);
    }
    let Some(window) = Window::at(now_us) else {
        return Err(LanSyncError::InvalidClock);
    };
    let mut report = LanSyncReport::default();
    match drive(session, store, local_device, window, &mut report).await {
        Ok(()) => Ok(report),
        Err(failure) => {
            close_after_failure(session, &failure).await;
            Err(failure.error)
        }
    }
}

async fn drive<S: LanSyncStore>(
    session: &mut LanSession,
    store: &mut S,
    local_device: DeviceId,
    window: Window,
    report: &mut LanSyncReport,
) -> Result<(), Failure> {
    let wanted = exchange_summaries(session, store, window).await?;
    let peer_wants = exchange_requests(session, &wanted, window).await?;
    let peer_device = session.identity().device_id;
    if local_serves_first(local_device, peer_device)? {
        serve(session, store, peer_device, &peer_wants, report).await?;
        receive_wanted(session, store, &wanted, report).await
    } else {
        receive_wanted(session, store, &wanted, report).await?;
        serve(session, store, peer_device, &peer_wants, report).await
    }
}

/// Best-effort farewell: a coarse error code to the peer, then close. Teardown errors are moot.
async fn close_after_failure(session: &mut LanSession, failure: &Failure) {
    if let Some(code) = failure.notify {
        let frame = LanError {
            code,
            event_id: None,
        };
        if let Ok(body) = encode_error(&frame) {
            let _ = session.send_body(LanFrameKind::LanError, body).await;
        }
    }
    let _ = session.abort().await;
}

fn local_serves_first(local: DeviceId, peer: DeviceId) -> Result<bool, Failure> {
    let local_bytes: &[u8] = local.as_bytes();
    let peer_bytes: &[u8] = peer.as_bytes();
    match local_bytes.cmp(peer_bytes) {
        std::cmp::Ordering::Less => Ok(true),
        std::cmp::Ordering::Greater => Ok(false),
        std::cmp::Ordering::Equal => Err(Failure::violation(LanErrorCode::InvalidFrame)),
    }
}

fn expect_kind(
    frame: LanFrame,
    expected: LanFrameKind,
    code: LanErrorCode,
) -> Result<LanFrame, Failure> {
    if frame.kind == expected {
        return Ok(frame);
    }
    if frame.kind == LanFrameKind::LanError {
        let reported = decode_error(&frame.body_cbor)
            .map(|error| error.code)
            .map_err(Failure::bad_body)?;
        return Err(Failure {
            error: LanSyncError::PeerReported(reported),
            notify: None,
        });
    }
    Err(Failure::violation(code))
}

fn differing_buckets(local: &[LanBucketDigest], peer: &[LanBucketDigest]) -> Vec<i64> {
    let known = local
        .iter()
        .map(|digest| (digest.bucket_id, digest.hash))
        .collect::<BTreeMap<_, _>>();
    peer.iter()
        .filter(|digest| known.get(&digest.bucket_id) != Some(&digest.hash))
        .map(|digest| digest.bucket_id)
        .collect()
}

async fn exchange_summaries<S: LanSyncStore>(
    session: &mut LanSession,
    store: &mut S,
    window: Window,
) -> Result<Vec<i64>, Failure> {
    let summary = LanBucketSummary {
        entries: store.bucket_digests(window.first, window.last)?,
    };
    let body = encode_bucket_summary(&summary).map_err(Failure::encode)?;
    let frame = session
        .exchange_body(LanFrameKind::LanBucketSummary, body)
        .await?;
    let frame = expect_kind(
        frame,
        LanFrameKind::LanBucketSummary,
        LanErrorCode::SummaryRequired,
    )?;
    let peer = decode_bucket_summary(&frame.body_cbor).map_err(Failure::bad_body)?;
    if peer.entries.iter().any(|d| !window.contains(d.bucket_id)) {
        return Err(Failure::violation(LanErrorCode::RequestOutOfWindow));
    }
    Ok(differing_buckets(&summary.entries, &peer.entries))
}

async fn exchange_requests(
    session: &mut LanSession,
    wanted: &[i64],
    window: Window,
) -> Result<Vec<i64>, Failure> {
    let request = LanBucketRequest {
        bucket_ids: wanted.to_vec(),
    };
    let body = encode_bucket_request(&request).map_err(Failure::encode)?;
    let frame = session
        .exchange_body(LanFrameKind::LanBucketRequest, body)
        .await?;
    let frame = expect_kind(
        frame,
        LanFrameKind::LanBucketRequest,
        LanErrorCode::InvalidFrame,
    )?;
    let peer = decode_bucket_request(&frame.body_cbor).map_err(Failure::bad_body)?;
    if peer.bucket_ids.iter().any(|id| !window.contains(*id)) {
        return Err(Failure::violation(LanErrorCode::RequestOutOfWindow));
    }
    Ok(peer.bucket_ids)
}

async fn serve<S: LanSyncStore>(
    session: &mut LanSession,
    store: &mut S,
    peer_device: DeviceId,
    buckets: &[i64],
    report: &mut LanSyncReport,
) -> Result<(), Failure> {
    let last_index = buckets.len().saturating_sub(1);
    for (index, bucket_id) in buckets.iter().enumerate() {
        let is_last_bucket = index == last_index;
        serve_bucket(
            session,
            store,
            (peer_device, *bucket_id, is_last_bucket),
            report,
        )
        .await?;
    }
    Ok(())
}

async fn serve_bucket<S: LanSyncStore>(
    session: &mut LanSession,
    store: &mut S,
    target: (DeviceId, i64, bool),
    report: &mut LanSyncReport,
) -> Result<(), Failure> {
    let (peer_device, bucket_id, is_last_bucket) = target;
    let mut after: Option<LanEnvelopeCursor> = None;
    loop {
        let request = LanEnvelopePageRequest {
            bucket_id,
            exclude_device: peer_device,
            after: after.take(),
            limit: LAN_MAX_BATCH_EVENTS,
        };
        let LanEnvelopePage { items, exhausted } = store.envelope_page(&request)?;
        if items.len() > LAN_MAX_BATCH_EVENTS || (!exhausted && items.is_empty()) {
            return Err(Failure::store_fault());
        }
        let is_final = exhausted && is_last_bucket;
        let next_after = items.last().map(|item| item.cursor.clone());
        if !items.is_empty() || is_final {
            send_batch(session, items, is_final, report).await?;
        }
        if exhausted {
            return Ok(());
        }
        after = next_after;
    }
}

async fn send_batch(
    session: &mut LanSession,
    items: Vec<LanOutgoingEnvelope>,
    is_final: bool,
    report: &mut LanSyncReport,
) -> Result<(), Failure> {
    let sent_ids: Vec<EventId> = items.iter().map(|item| item.cursor.event_id).collect();
    let envelopes = items.into_iter().map(|item| item.bytes).collect();
    let batch = LanEnvelopeBatch {
        envelopes,
        is_final,
    };
    let body = encode_envelope_batch(&batch).map_err(Failure::encode)?;
    session
        .send_body(LanFrameKind::LanEnvelopeBatch, body)
        .await?;
    read_receipt(session, &sent_ids, report).await
}

async fn read_receipt(
    session: &mut LanSession,
    sent_ids: &[EventId],
    report: &mut LanSyncReport,
) -> Result<(), Failure> {
    let frame = session.receive().await?;
    let frame = expect_kind(frame, LanFrameKind::LanAck, LanErrorCode::InvalidFrame)?;
    let ack = decode_ack(&frame.body_cbor).map_err(Failure::bad_body)?;
    let sent_keys: BTreeSet<Vec<u8>> = sent_ids.iter().map(|id| id.as_bytes().to_vec()).collect();
    let rejected = usize::try_from(ack.rejected_count)
        .map_err(|_| Failure::violation(LanErrorCode::InvalidFrame))?;
    let unknown_id = ack
        .accepted
        .iter()
        .any(|id| !sent_keys.contains(id.as_bytes().as_slice()));
    if unknown_id || ack.accepted.len().saturating_add(rejected) != sent_ids.len() {
        return Err(Failure::violation(LanErrorCode::InvalidFrame));
    }
    for _ in 0..rejected {
        read_rejection(session, &sent_keys).await?;
    }
    report.sent = report.sent.saturating_add(ack.accepted.len());
    report.rejected_by_peer = report.rejected_by_peer.saturating_add(rejected);
    Ok(())
}

async fn read_rejection(
    session: &mut LanSession,
    sent_keys: &BTreeSet<Vec<u8>>,
) -> Result<(), Failure> {
    let frame = session.receive().await?;
    let error = decode_error(&frame.body_cbor).map_err(Failure::bad_body)?;
    let known_id = error
        .event_id
        .as_ref()
        .is_none_or(|id| sent_keys.contains(id.as_bytes().as_slice()));
    if frame.kind != LanFrameKind::LanError
        || error.code != LanErrorCode::EnvelopeRejected
        || !known_id
    {
        return Err(Failure::violation(LanErrorCode::InvalidFrame));
    }
    Ok(())
}

async fn receive_wanted<S: LanSyncStore>(
    session: &mut LanSession,
    store: &mut S,
    wanted: &[i64],
    report: &mut LanSyncReport,
) -> Result<(), Failure> {
    if wanted.is_empty() {
        return Ok(());
    }
    let allowed: BTreeSet<i64> = wanted.iter().copied().collect();
    let cap = LAN_BUCKET_MAX_EVENTS.saturating_mul(wanted.len());
    let mut received = 0usize;
    loop {
        let frame = session.receive().await?;
        let frame = expect_kind(
            frame,
            LanFrameKind::LanEnvelopeBatch,
            LanErrorCode::InvalidFrame,
        )?;
        let batch = decode_envelope_batch(&frame.body_cbor).map_err(Failure::bad_body)?;
        report.batches_received = report.batches_received.saturating_add(1);
        received = received.saturating_add(batch.envelopes.len());
        if received > cap {
            return Err(Failure::violation(LanErrorCode::BatchTooLarge));
        }
        let is_final = batch.is_final;
        handle_batch(session, store, &allowed, &batch.envelopes, report).await?;
        if is_final {
            return Ok(());
        }
    }
}

struct Verdict {
    accepted: Vec<EventId>,
    rejected: Vec<Option<EventId>>,
}

async fn handle_batch<S: LanSyncStore>(
    session: &mut LanSession,
    store: &mut S,
    allowed: &BTreeSet<i64>,
    envelopes: &[Vec<u8>],
    report: &mut LanSyncReport,
) -> Result<(), Failure> {
    let metas = describe_all(store, allowed, envelopes)?;
    let verdict = ingest_all(store, envelopes, &metas, report)?;
    send_verdict(session, verdict).await
}

/// Checks every envelope was requested before any of them is verified or stored.
fn describe_all<S: LanSyncStore>(
    store: &S,
    allowed: &BTreeSet<i64>,
    envelopes: &[Vec<u8>],
) -> Result<Vec<Option<LanEnvelopeMeta>>, Failure> {
    let mut metas = Vec::with_capacity(envelopes.len());
    for envelope in envelopes {
        match store.describe_envelope(envelope) {
            Ok(meta) if allowed.contains(&meta.bucket_id) => metas.push(Some(meta)),
            Ok(_) => return Err(Failure::violation(LanErrorCode::EnvelopeNotRequested)),
            Err(LanIngestRejection::Envelope) => metas.push(None),
            Err(LanIngestRejection::SessionFatal) => return Err(Failure::fatal()),
        }
    }
    Ok(metas)
}

fn ingest_all<S: LanSyncStore>(
    store: &mut S,
    envelopes: &[Vec<u8>],
    metas: &[Option<LanEnvelopeMeta>],
    report: &mut LanSyncReport,
) -> Result<Verdict, Failure> {
    let mut verdict = Verdict {
        accepted: Vec::new(),
        rejected: Vec::new(),
    };
    for (envelope, meta) in envelopes.iter().zip(metas) {
        let Some(meta) = meta else {
            report.rejected = report.rejected.saturating_add(1);
            verdict.rejected.push(None);
            continue;
        };
        match store.ingest_envelope(envelope) {
            Ok(LanIngestOutcome::Inserted) => {
                report.inserted = report.inserted.saturating_add(1);
                verdict.accepted.push(meta.event_id);
            }
            Ok(LanIngestOutcome::AlreadyPresent) => {
                report.already_present = report.already_present.saturating_add(1);
                verdict.accepted.push(meta.event_id);
            }
            Err(LanIngestRejection::Envelope) => {
                report.rejected = report.rejected.saturating_add(1);
                verdict.rejected.push(Some(meta.event_id));
            }
            Err(LanIngestRejection::SessionFatal) => return Err(Failure::fatal()),
        }
    }
    Ok(verdict)
}

async fn send_verdict(session: &mut LanSession, verdict: Verdict) -> Result<(), Failure> {
    let rejected_count = u32::try_from(verdict.rejected.len())
        .map_err(|_| Failure::encode(LanFrameError::CountOutOfRange))?;
    let ack = LanAck {
        accepted: verdict.accepted,
        rejected_count,
    };
    let body = encode_ack(&ack).map_err(Failure::encode)?;
    session.send_body(LanFrameKind::LanAck, body).await?;
    for event_id in verdict.rejected {
        let frame = LanError {
            code: LanErrorCode::EnvelopeRejected,
            event_id,
        };
        let body = encode_error(&frame).map_err(Failure::encode)?;
        session.send_body(LanFrameKind::LanError, body).await?;
    }
    Ok(())
}

/// Reasons a session may not start (another) sync round; `None` means ready.
fn session_blocker(session: &LanSession) -> Option<LanSyncError> {
    if session.close_handle().is_closed() {
        return Some(LanSyncError::Transport(LanTransportError::SessionClosed));
    }
    if !session.roster_exchange_completed() {
        return Some(LanSyncError::RosterNotExchanged);
    }
    if !session.peer_still_authorized() {
        return Some(LanSyncError::Transport(
            LanTransportError::RosterVerificationFailed,
        ));
    }
    None
}
