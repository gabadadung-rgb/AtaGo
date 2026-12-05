//! Core-side operations behind the LAN delta sync (`ADR-0144` §2.8).
//!
//! Every call re-checks that the vault is unlocked and still in the epoch the round started in,
//! so a lock, shift change, or re-unlock ends the round at the next storage touch.

use std::cell::RefCell;
use std::collections::BTreeMap;

use atago_core::ids::{DeviceId, EventId};
use atago_vault_sql::lan_bucket_rows::{LanBucketRow, LanBucketRowsError};

use super::*;
use crate::constants::LAN_MAX_ENVELOPE_BYTES;
use crate::lan_bucket::LAN_BUCKET_SPAN_MICROS;
use crate::lan_bucket_build::{build_lan_buckets, LanBucketDigest};
use crate::lan_bucket_sync::{
    LanEnvelopeCursor, LanEnvelopeMeta, LanEnvelopePage, LanEnvelopePageRequest, LanIngestOutcome,
    LanIngestRejection, LanOutgoingEnvelope, LanSyncStore, LanSyncStoreError,
};
use crate::peer_envelope::parse_peer_envelope;

type CoreGuard = GuardedDb<SoftwareEd25519ActorSigner, SoftwareMldsa65DeviceSigner>;
type PageKey = (i64, Vec<u8>);

/// Facts captured once when a sync round starts.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LanSyncStart {
    pub(crate) epoch: u64,
    pub(crate) local_device: DeviceId,
    pub(crate) now_us: i64,
}

fn unavailable<E>(_: E) -> LanSyncStoreError {
    LanSyncStoreError::Unavailable
}

fn fatal_rejection<E>(_: E) -> LanIngestRejection {
    LanIngestRejection::SessionFatal
}

/// Cheap structural read of an envelope; the signature check happens later, in ingest.
pub(crate) fn describe_lan_envelope(
    envelope: &[u8],
) -> Result<LanEnvelopeMeta, LanIngestRejection> {
    if envelope.len() > LAN_MAX_ENVELOPE_BYTES {
        return Err(LanIngestRejection::Envelope);
    }
    let fields = parse_peer_envelope(envelope).map_err(|_| LanIngestRejection::Envelope)?;
    if fields.occurred_at_us < 0 {
        return Err(LanIngestRejection::Envelope);
    }
    Ok(LanEnvelopeMeta {
        event_id: fields.event_id,
        device_id: fields.device_id,
        bucket_id: fields.occurred_at_us / LAN_BUCKET_SPAN_MICROS,
    })
}

fn classify_peer_error(error: &PeerVerifyError) -> LanIngestRejection {
    match error {
        PeerVerifyError::RosterNotLoaded
        | PeerVerifyError::TenantMismatch
        | PeerVerifyError::RosterTooStale { .. }
        | PeerVerifyError::Store(_) => LanIngestRejection::SessionFatal,
        PeerVerifyError::MalformedEnvelope
        | PeerVerifyError::OwnDeviceEvent
        | PeerVerifyError::Rejected(_)
        | PeerVerifyError::PeerStaleOrRevokedBlocked(_)
        | PeerVerifyError::EquivocatingEvent
        | PeerVerifyError::ConflictingEventId
        | PeerVerifyError::Clock(_) => LanIngestRejection::Envelope,
    }
}

fn visit_page_row(
    row: &LanBucketRow<'_>,
    request: &LanEnvelopePageRequest,
    after: Option<&PageKey>,
    best: &mut BTreeMap<PageKey, Vec<u8>>,
) -> Result<(), LanSyncStoreError> {
    let fields = parse_peer_envelope(row.envelope_cbor).map_err(unavailable)?;
    if fields.event_id != row.event_id || fields.occurred_at_us != row.occurred_at_us {
        return Err(LanSyncStoreError::Unavailable);
    }
    if fields.device_id == request.exclude_device {
        return Ok(());
    }
    let key: PageKey = (row.occurred_at_us, row.event_id.as_bytes().to_vec());
    if after.is_some_and(|last| key <= *last) {
        return Ok(());
    }
    best.insert(key, row.envelope_cbor.to_vec());
    if best.len() > request.limit.saturating_add(1) {
        best.pop_last();
    }
    Ok(())
}

fn page_from_candidates(
    best: BTreeMap<PageKey, Vec<u8>>,
    limit: usize,
) -> Result<LanEnvelopePage, LanSyncStoreError> {
    let exhausted = best.len() <= limit;
    let mut items = Vec::with_capacity(best.len().min(limit));
    for ((occurred_at_us, id_bytes), bytes) in best.into_iter().take(limit) {
        let event_id = EventId::try_from_slice(&id_bytes).map_err(unavailable)?;
        items.push(LanOutgoingEnvelope {
            cursor: LanEnvelopeCursor {
                occurred_at_us,
                event_id,
            },
            bytes,
        });
    }
    Ok(LanEnvelopePage { items, exhausted })
}

fn collect_page(
    guard: &CoreGuard,
    request: &LanEnvelopePageRequest,
) -> Result<LanEnvelopePage, LanSyncStoreError> {
    let from_us = request
        .bucket_id
        .checked_mul(LAN_BUCKET_SPAN_MICROS)
        .ok_or(LanSyncStoreError::Unavailable)?;
    let to_us = from_us
        .checked_add(LAN_BUCKET_SPAN_MICROS)
        .ok_or(LanSyncStoreError::Unavailable)?;
    let after: Option<PageKey> = request
        .after
        .as_ref()
        .map(|cursor| (cursor.occurred_at_us, cursor.event_id.as_bytes().to_vec()));
    let mut best: BTreeMap<PageKey, Vec<u8>> = BTreeMap::new();
    guard
        .for_each_lan_bucket_row(from_us, to_us, |row| {
            visit_page_row(&row, request, after.as_ref(), &mut best)
        })
        .map_err(|error| match error {
            LanBucketRowsError::Database(_) => LanSyncStoreError::Unavailable,
            LanBucketRowsError::Visitor(inner) => inner,
        })?;
    page_from_candidates(best, request.limit)
}

impl<S, P, D, E, T> ClientEngineCore<S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    pub(crate) fn begin_lan_bucket_sync(&mut self) -> Result<LanSyncStart, ClientEngineError> {
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        let local_device = self
            .guard
            .as_ref()
            .ok_or(ClientEngineError::VaultLocked)?
            .device_id();
        Ok(LanSyncStart {
            epoch: self.view_state().session_epoch,
            local_device,
            now_us: self.time_source.now_unix_micros(),
        })
    }

    pub(crate) fn lan_sync_digests(
        &mut self,
        epoch: u64,
        first_bucket: i64,
        last_bucket: i64,
    ) -> Result<Vec<LanBucketDigest>, LanSyncStoreError> {
        self.ensure_same_unlocked_epoch(epoch)
            .map_err(unavailable)?;
        let guard = self.guard.as_ref().ok_or(LanSyncStoreError::Unavailable)?;
        build_lan_buckets(guard, first_bucket, last_bucket).map_err(LanSyncStoreError::from)
    }

    pub(crate) fn lan_sync_page(
        &mut self,
        epoch: u64,
        request: &LanEnvelopePageRequest,
    ) -> Result<LanEnvelopePage, LanSyncStoreError> {
        self.ensure_same_unlocked_epoch(epoch)
            .map_err(unavailable)?;
        let guard = self.guard.as_ref().ok_or(LanSyncStoreError::Unavailable)?;
        collect_page(guard, request)
    }

    pub(crate) fn lan_sync_ingest(
        &mut self,
        epoch: u64,
        envelope: &[u8],
    ) -> Result<LanIngestOutcome, LanIngestRejection> {
        if envelope.len() > LAN_MAX_ENVELOPE_BYTES {
            return Err(LanIngestRejection::Envelope);
        }
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now).map_err(fatal_rejection)?;
        self.ensure_same_unlocked_epoch(epoch)
            .map_err(fatal_rejection)?;
        let clock = PeerClockInputs::sample(&self.time_source, None);
        let registry = pos_type_registry().map_err(fatal_rejection)?;
        let guard = self
            .guard
            .as_ref()
            .ok_or(LanIngestRejection::SessionFatal)?;
        let outcome = verify_and_ingest_peer_event(
            guard,
            &self.config.tenant_id,
            envelope,
            clock.physical_now_us,
            clock,
            &registry,
            AdmitProfile::Production,
        )
        .map_err(|error| classify_peer_error(&error))?;
        Ok(match outcome {
            VerifiedPeerIngestOutcome::Inserted
            | VerifiedPeerIngestOutcome::InsertedWithClockWarning => LanIngestOutcome::Inserted,
            VerifiedPeerIngestOutcome::AlreadyPresent => LanIngestOutcome::AlreadyPresent,
        })
    }

    /// Rebuilds the cashier projection once per round, only when something was inserted.
    pub(crate) fn finish_lan_bucket_sync(
        &mut self,
        inserted_any: bool,
    ) -> Result<(), ClientEngineError> {
        if !inserted_any {
            return Ok(());
        }
        let now = MonotonicMicros(self.time_source.now_monotonic_micros());
        self.require_unlocked_guard(now)?;
        self.rebuild_active_projection(now)
    }
}

/// `LanSyncStore` over the shared core. Borrows are short and never held across an await.
pub(crate) struct CoreLanSyncStore<'a, 'b, S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    core: &'a RefCell<&'b mut ClientEngineCore<S, P, D, E, T>>,
    epoch: u64,
    inserted_any: bool,
}

impl<'a, 'b, S, P, D, E, T> CoreLanSyncStore<'a, 'b, S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    pub(crate) fn new(
        core: &'a RefCell<&'b mut ClientEngineCore<S, P, D, E, T>>,
        epoch: u64,
    ) -> Self {
        Self {
            core,
            epoch,
            inserted_any: false,
        }
    }

    pub(crate) fn inserted_any(&self) -> bool {
        self.inserted_any
    }
}

impl<S, P, D, E, T> LanSyncStore for CoreLanSyncStore<'_, '_, S, P, D, E, T>
where
    S: DeviceSecretPort,
    P: DeviceSecurityPort,
    D: DeviceSignerPort,
    E: EntropyPort,
    T: TimeSource,
{
    fn bucket_digests(
        &mut self,
        first_bucket: i64,
        last_bucket: i64,
    ) -> Result<Vec<LanBucketDigest>, LanSyncStoreError> {
        let mut core = self.core.try_borrow_mut().map_err(unavailable)?;
        core.lan_sync_digests(self.epoch, first_bucket, last_bucket)
    }

    fn envelope_page(
        &mut self,
        request: &LanEnvelopePageRequest,
    ) -> Result<LanEnvelopePage, LanSyncStoreError> {
        let mut core = self.core.try_borrow_mut().map_err(unavailable)?;
        core.lan_sync_page(self.epoch, request)
    }

    fn describe_envelope(&self, envelope: &[u8]) -> Result<LanEnvelopeMeta, LanIngestRejection> {
        describe_lan_envelope(envelope)
    }

    fn ingest_envelope(&mut self, envelope: &[u8]) -> Result<LanIngestOutcome, LanIngestRejection> {
        let mut core = self
            .core
            .try_borrow_mut()
            .map_err(|_| LanIngestRejection::SessionFatal)?;
        let outcome = core.lan_sync_ingest(self.epoch, envelope)?;
        if outcome == LanIngestOutcome::Inserted {
            self.inserted_any = true;
        }
        Ok(outcome)
    }
}
