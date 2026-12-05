#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::float_arithmetic,
    clippy::fallible_impl_from
)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use atago_client_engine::constants::{
    LAN_FRAME_SCHEMA_V1, LAN_MAX_BATCH_EVENTS, LAN_PROTOCOL_VERSION,
};
use atago_client_engine::lan_bucket_build::{LanBucketDigest, LAN_BUCKET_MAX_WINDOW_BUCKETS};
use atago_client_engine::lan_bucket_sync::{
    run_lan_bucket_sync, LanEnvelopeCursor, LanEnvelopeMeta, LanEnvelopePage,
    LanEnvelopePageRequest, LanIngestOutcome, LanIngestRejection, LanOutgoingEnvelope,
    LanSyncError, LanSyncStore, LanSyncStoreError,
};
use atago_client_engine::lan_certificate::{
    issue_lan_device_certificate, LanCertificateIssueInput, StaticRosterVerifier,
};
use atago_client_engine::lan_frames::{
    decode_error, encode_bucket_request, encode_bucket_summary, encode_envelope_batch,
    LanBucketRequest, LanBucketSummary, LanEnvelopeBatch, LanErrorCode,
};
use atago_client_engine::lan_registry::LanSessionRegistry;
use atago_client_engine::lan_transport::{
    LanAddressMode, LanFrame, LanFrameKind, LanPeerAddress, LanSession, LanTlsMaterials,
    LanTransportConfig, LanTransportError, OpenSslLanTransport, SoftwareEd25519LanTlsKey,
};
use atago_client_engine::LanTransportPort;
use atago_core::actor_record::ActorStatus;
use atago_core::constants::{ED25519_SEED_LEN, MLDSA65_PUBKEY_LEN, UUID_LEN};
use atago_core::device_record::DeviceStatus;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_vault_sql::peer_roster::{
    RosterActorEntry, RosterDeviceEntry, StoreRiskTier, StoreRosterSnapshot, StoredStoreRoster,
    STORE_ROSTER_SCHEMA_V1,
};
use ed25519_dalek::{Signer, SigningKey};
use openssl::pkey::{Id, PKey};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const NOW_US: i64 = 1_800_000_000_000_000;
const MICROS_PER_MINUTE: i64 = 60_000_000;
const BUCKET_SPAN_US: i64 = 3_600_000_000;
const NOW_BUCKET: i64 = NOW_US / BUCKET_SPAN_US;
const TENANT_ID: [u8; UUID_LEN] = [0x71; UUID_LEN];
const DEVICE_A: [u8; UUID_LEN] = [0xA1; UUID_LEN];
const DEVICE_B: [u8; UUID_LEN] = [0xB2; UUID_LEN];
const DEVICE_A_SEED: [u8; ED25519_SEED_LEN] = [0x5A; ED25519_SEED_LEN];
const DEVICE_B_SEED: [u8; ED25519_SEED_LEN] = [0x5B; ED25519_SEED_LEN];
const SERVER_ROSTER_SEED: [u8; ED25519_SEED_LEN] = [0x71; ED25519_SEED_LEN];
const CHUNKED_EVENT_COUNT: u16 = 150;
const FAR_OUTSIDE_BUCKET: i64 = 100;
const REGISTRY_WAIT_MILLIS: u64 = 100;
const REGISTRY_DEADLINE_SECS: u64 = 5;

// ---------------------------------------------------------------- fake store

#[derive(Clone)]
struct FakeEvent {
    event_id: EventId,
    device_id: DeviceId,
    at_us: i64,
}

fn at(bucket_back: i64, micros: i64) -> i64 {
    (NOW_BUCKET - bucket_back) * BUCKET_SPAN_US + micros
}

fn id_bytes(n: u16) -> Vec<u8> {
    let mut raw = Vec::with_capacity(UUID_LEN);
    raw.extend_from_slice(&n.to_be_bytes());
    raw.resize(UUID_LEN, 0x5E);
    raw
}

fn event(
    n: u16,
    device: [u8; UUID_LEN],
    bucket_back: i64,
    micros: i64,
) -> Result<FakeEvent, Box<dyn std::error::Error>> {
    Ok(FakeEvent {
        event_id: EventId::try_from_slice(&id_bytes(n))?,
        device_id: DeviceId::from_bytes(device),
        at_us: at(bucket_back, micros),
    })
}

fn envelope_of(event: &FakeEvent) -> Vec<u8> {
    let mut wire = Vec::new();
    wire.extend_from_slice(event.event_id.as_bytes());
    wire.extend_from_slice(event.device_id.as_bytes());
    wire.extend_from_slice(&event.at_us.to_be_bytes());
    wire
}

fn parse_envelope(bytes: &[u8]) -> Option<FakeEvent> {
    let (id, rest) = bytes.split_at_checked(UUID_LEN)?;
    let (device, rest) = rest.split_at_checked(UUID_LEN)?;
    let at_raw: [u8; 8] = rest.try_into().ok()?;
    let device: [u8; UUID_LEN] = device.try_into().ok()?;
    Some(FakeEvent {
        event_id: EventId::try_from_slice(id).ok()?,
        device_id: DeviceId::from_bytes(device),
        at_us: i64::from_be_bytes(at_raw),
    })
}

struct FakeStore {
    local_device: DeviceId,
    events: BTreeMap<Vec<u8>, FakeEvent>,
    reject_ids: BTreeSet<Vec<u8>>,
    fatal_on_ingest: bool,
    salt: u8,
    ingest_calls: usize,
    page_limits: Vec<usize>,
    digests_error: Option<LanSyncStoreError>,
}

impl FakeStore {
    fn new(local: [u8; UUID_LEN], events: Vec<FakeEvent>) -> Self {
        Self {
            local_device: DeviceId::from_bytes(local),
            events: events
                .into_iter()
                .map(|e| (e.event_id.as_bytes().to_vec(), e))
                .collect(),
            reject_ids: BTreeSet::new(),
            fatal_on_ingest: false,
            salt: 0,
            ingest_calls: 0,
            page_limits: Vec::new(),
            digests_error: None,
        }
    }
}

fn sort_key(event: &FakeEvent) -> (i64, Vec<u8>) {
    (event.at_us, event.event_id.as_bytes().to_vec())
}

impl LanSyncStore for FakeStore {
    fn bucket_digests(
        &mut self,
        first_bucket: i64,
        last_bucket: i64,
    ) -> Result<Vec<LanBucketDigest>, LanSyncStoreError> {
        if let Some(error) = self.digests_error {
            return Err(error);
        }
        let salt = self.salt;
        let mut groups: BTreeMap<i64, Vec<&Vec<u8>>> = BTreeMap::new();
        for (key, item) in &self.events {
            let bucket = item.at_us / BUCKET_SPAN_US;
            if bucket >= first_bucket && bucket <= last_bucket {
                groups.entry(bucket).or_default().push(key);
            }
        }
        Ok(groups
            .into_iter()
            .map(|(bucket_id, keys)| {
                let mut hasher = blake3::Hasher::new();
                hasher.update(&[salt]);
                for key in keys {
                    hasher.update(key);
                }
                LanBucketDigest {
                    bucket_id,
                    hash: *hasher.finalize().as_bytes(),
                }
            })
            .collect())
    }

    fn envelope_page(
        &mut self,
        request: &LanEnvelopePageRequest,
    ) -> Result<LanEnvelopePage, LanSyncStoreError> {
        self.page_limits.push(request.limit);
        let mut matching: Vec<&FakeEvent> = self
            .events
            .values()
            .filter(|e| {
                e.at_us / BUCKET_SPAN_US == request.bucket_id
                    && e.device_id != request.exclude_device
            })
            .collect();
        matching.sort_by_key(|e| sort_key(e));
        let after = request
            .after
            .as_ref()
            .map(|c| (c.occurred_at_us, c.event_id.as_bytes().to_vec()));
        let remaining: Vec<&FakeEvent> = matching
            .into_iter()
            .filter(|e| after.as_ref().is_none_or(|cursor| sort_key(e) > *cursor))
            .collect();
        let exhausted = remaining.len() <= request.limit;
        let items = remaining
            .into_iter()
            .take(request.limit)
            .map(|e| LanOutgoingEnvelope {
                cursor: LanEnvelopeCursor {
                    occurred_at_us: e.at_us,
                    event_id: e.event_id,
                },
                bytes: envelope_of(e),
            })
            .collect();
        Ok(LanEnvelopePage { items, exhausted })
    }

    fn describe_envelope(&self, envelope: &[u8]) -> Result<LanEnvelopeMeta, LanIngestRejection> {
        let parsed = parse_envelope(envelope).ok_or(LanIngestRejection::Envelope)?;
        Ok(LanEnvelopeMeta {
            event_id: parsed.event_id,
            device_id: parsed.device_id,
            bucket_id: parsed.at_us / BUCKET_SPAN_US,
        })
    }

    fn ingest_envelope(&mut self, envelope: &[u8]) -> Result<LanIngestOutcome, LanIngestRejection> {
        self.ingest_calls += 1;
        if self.fatal_on_ingest {
            return Err(LanIngestRejection::SessionFatal);
        }
        let parsed = parse_envelope(envelope).ok_or(LanIngestRejection::Envelope)?;
        let key = parsed.event_id.as_bytes().to_vec();
        if parsed.device_id == self.local_device || self.reject_ids.contains(&key) {
            return Err(LanIngestRejection::Envelope);
        }
        if self.events.contains_key(&key) {
            return Ok(LanIngestOutcome::AlreadyPresent);
        }
        self.events.insert(key, parsed);
        Ok(LanIngestOutcome::Inserted)
    }
}

fn window() -> (i64, i64) {
    (NOW_BUCKET - (LAN_BUCKET_MAX_WINDOW_BUCKETS - 1), NOW_BUCKET)
}

// ------------------------------------------------------------ session fixture

struct DeviceMaterial {
    device_id: DeviceId,
    seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    certificate_pem: Vec<u8>,
    ed25519_pub: [u8; 32],
}

fn device_material(
    device_bytes: [u8; UUID_LEN],
    seed_bytes: [u8; ED25519_SEED_LEN],
) -> Result<DeviceMaterial, Box<dyn std::error::Error>> {
    let device_id = DeviceId::from_bytes(device_bytes);
    let seed = Zeroizing::new(seed_bytes);
    let key = PKey::private_key_from_raw_bytes(seed.as_slice(), Id::ED25519)?;
    let input = LanCertificateIssueInput {
        tenant_id: TENANT_ID,
        device_id,
        roster_seq: 1,
        store_tier: StoreRiskTier::Standard,
        not_before_us: NOW_US,
    };
    let (certificate_pem, identity) = issue_lan_device_certificate(&key, &input)?;
    Ok(DeviceMaterial {
        device_id,
        seed,
        certificate_pem,
        ed25519_pub: identity.ed25519_pub,
    })
}

fn tls_materials(material: &DeviceMaterial) -> LanTlsMaterials {
    LanTlsMaterials {
        certificate_pem: material.certificate_pem.clone(),
        device_key: Arc::new(SoftwareEd25519LanTlsKey::new(
            material.device_id,
            material.seed.clone(),
        )),
    }
}

fn roster_device(material: &DeviceMaterial) -> RosterDeviceEntry {
    RosterDeviceEntry {
        device_id: material.device_id,
        ed25519_pub: material.ed25519_pub,
        mldsa65_pub: [0; MLDSA65_PUBKEY_LEN],
        status: DeviceStatus::Active,
        server_device_head_hash: Hash32::ZERO,
    }
}

fn signed_snapshot(
    a: &DeviceMaterial,
    b: &DeviceMaterial,
) -> Result<StoreRosterSnapshot, Box<dyn std::error::Error>> {
    let signing_key = SigningKey::from_bytes(&SERVER_ROSTER_SEED);
    let mut snapshot = StoreRosterSnapshot {
        schema: STORE_ROSTER_SCHEMA_V1,
        tenant_id: TENANT_ID,
        roster_seq: 1,
        issued_at_micros: NOW_US,
        store_tier: StoreRiskTier::Standard,
        owner_keys: Vec::new(),
        devices: vec![roster_device(a), roster_device(b)],
        actors: vec![RosterActorEntry {
            actor_id: ActorId::from_bytes([0xC1; UUID_LEN]),
            ed25519_pub: [0xC2; 32],
            status: ActorStatus::Active,
        }],
        certs: Vec::new(),
        revoked_cert_ids: BTreeSet::new(),
        server_roster_sig: None,
    };
    let preimage = snapshot.signature_preimage()?;
    snapshot.server_roster_sig = Some(signing_key.sign(&preimage).to_bytes());
    Ok(snapshot)
}

fn roster_verifier(snapshot: StoreRosterSnapshot) -> Arc<StaticRosterVerifier> {
    Arc::new(StaticRosterVerifier::new(
        StoredStoreRoster {
            snapshot,
            received_at_micros: NOW_US,
        },
        NOW_US + MICROS_PER_MINUTE,
    ))
}

async fn reserve_loopback_port() -> Result<u16, std::io::Error> {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let port = listener.local_addr()?.port();
    drop(listener);
    Ok(port)
}

fn hello_frame(session: &LanSession) -> LanFrame {
    LanFrame {
        schema: LAN_FRAME_SCHEMA_V1,
        protocol_version: LAN_PROTOCOL_VERSION,
        session_id: session.local_session_id(),
        sequence: 0,
        kind: LanFrameKind::LanHello,
        body_cbor: vec![0xA0],
    }
}

struct Fixture {
    a: DeviceMaterial,
    b: DeviceMaterial,
    snapshot: StoreRosterSnapshot,
}

impl Fixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let a = device_material(DEVICE_A, DEVICE_A_SEED)?;
        let b = device_material(DEVICE_B, DEVICE_B_SEED)?;
        let snapshot = signed_snapshot(&a, &b)?;
        Ok(Self { a, b, snapshot })
    }

    /// Server-side session is device A, client-side session is device B.
    async fn connect(&self) -> Result<(LanSession, LanSession), Box<dyn std::error::Error>> {
        let port = reserve_loopback_port().await?;
        let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let listener = OpenSslLanTransport
            .listen(
                LanTransportConfig {
                    listen_address: address,
                    mode: LanAddressMode::TestLoopback,
                },
                tls_materials(&self.a),
                roster_verifier(self.snapshot.clone()),
            )
            .await?;
        let server = listener.accept();
        let client = OpenSslLanTransport.connect(
            LanPeerAddress {
                host: address.ip(),
                port,
            },
            LanAddressMode::TestLoopback,
            tls_materials(&self.b),
            roster_verifier(self.snapshot.clone()),
        );
        let (server_session, client_session) = tokio::join!(server, client);
        Ok((server_session?, client_session?))
    }

    async fn hello(&self) -> Result<(LanSession, LanSession), Box<dyn std::error::Error>> {
        let (mut server, mut client) = self.connect().await?;
        client.send(hello_frame(&client)).await?;
        server.receive().await?;
        server.send(hello_frame(&server)).await?;
        client.receive().await?;
        Ok((server, client))
    }

    async fn ready(&self) -> Result<(LanSession, LanSession), Box<dyn std::error::Error>> {
        let (mut server, mut client) = self.hello().await?;
        let (from_client, from_server) = tokio::join!(
            server.exchange_roster_snapshot(&self.snapshot),
            client.exchange_roster_snapshot(&self.snapshot)
        );
        let _client_roster = from_client?;
        let _server_roster = from_server?;
        Ok((server, client))
    }
}

fn a_id() -> DeviceId {
    DeviceId::from_bytes(DEVICE_A)
}

fn b_id() -> DeviceId {
    DeviceId::from_bytes(DEVICE_B)
}

// ------------------------------------------------------------- honest syncs

#[tokio::test]
async fn both_sides_converge_and_digests_match() -> TestResult {
    let fx = Fixture::new()?;
    let (mut sa, mut sb) = fx.ready().await?;
    let mut store_a = FakeStore::new(
        DEVICE_A,
        vec![event(1, DEVICE_A, 2, 10)?, event(2, DEVICE_A, 0, 20)?],
    );
    let mut store_b = FakeStore::new(DEVICE_B, vec![event(3, DEVICE_B, 2, 30)?]);
    let (ra, rb) = tokio::join!(
        run_lan_bucket_sync(&mut sa, &mut store_a, a_id(), NOW_US),
        run_lan_bucket_sync(&mut sb, &mut store_b, b_id(), NOW_US)
    );
    let (ra, rb) = (ra?, rb?);
    assert_eq!((ra.inserted, rb.inserted), (1, 2));
    assert_eq!((ra.sent, rb.sent), (2, 1));
    let (first, last) = window();
    assert_eq!(
        store_a.bucket_digests(first, last)?,
        store_b.bucket_digests(first, last)?
    );
    Ok(())
}

#[tokio::test]
async fn identical_stores_transfer_nothing() -> TestResult {
    let fx = Fixture::new()?;
    let (mut sa, mut sb) = fx.ready().await?;
    let shared = vec![event(1, DEVICE_A, 1, 10)?, event(2, DEVICE_B, 1, 20)?];
    let mut store_a = FakeStore::new(DEVICE_A, shared.clone());
    let mut store_b = FakeStore::new(DEVICE_B, shared);
    let (ra, rb) = tokio::join!(
        run_lan_bucket_sync(&mut sa, &mut store_a, a_id(), NOW_US),
        run_lan_bucket_sync(&mut sb, &mut store_b, b_id(), NOW_US)
    );
    let (ra, rb) = (ra?, rb?);
    assert_eq!((ra.inserted, ra.sent, rb.inserted, rb.sent), (0, 0, 0, 0));
    assert_eq!((store_a.ingest_calls, store_b.ingest_calls), (0, 0));
    assert!(store_a.page_limits.is_empty() && store_b.page_limits.is_empty());
    Ok(())
}

#[tokio::test]
async fn already_present_events_are_acked_without_duplicates() -> TestResult {
    let fx = Fixture::new()?;
    let (mut sa, mut sb) = fx.ready().await?;
    let shared = vec![event(1, DEVICE_A, 1, 10)?, event(2, DEVICE_B, 1, 20)?];
    let mut store_a = FakeStore::new(DEVICE_A, shared.clone());
    let mut store_b = FakeStore::new(DEVICE_B, shared);
    store_a.salt = 1;
    store_b.salt = 2;
    let (ra, rb) = tokio::join!(
        run_lan_bucket_sync(&mut sa, &mut store_a, a_id(), NOW_US),
        run_lan_bucket_sync(&mut sb, &mut store_b, b_id(), NOW_US)
    );
    let (ra, rb) = (ra?, rb?);
    assert_eq!((ra.inserted, ra.already_present, ra.rejected), (0, 1, 0));
    assert_eq!((rb.inserted, rb.already_present, rb.rejected), (0, 1, 0));
    assert_eq!((store_a.events.len(), store_b.events.len()), (2, 2));
    Ok(())
}

#[tokio::test]
async fn large_bucket_is_sent_in_batches_of_at_most_64() -> TestResult {
    let fx = Fixture::new()?;
    let (mut sa, mut sb) = fx.ready().await?;
    let mut events = Vec::new();
    for n in 0..CHUNKED_EVENT_COUNT {
        events.push(event(n, DEVICE_A, 1, i64::from(n))?);
    }
    let mut store_a = FakeStore::new(DEVICE_A, events);
    let mut store_b = FakeStore::new(DEVICE_B, vec![]);
    let (ra, rb) = tokio::join!(
        run_lan_bucket_sync(&mut sa, &mut store_a, a_id(), NOW_US),
        run_lan_bucket_sync(&mut sb, &mut store_b, b_id(), NOW_US)
    );
    let (ra, rb) = (ra?, rb?);
    assert_eq!(rb.inserted, usize::from(CHUNKED_EVENT_COUNT));
    assert_eq!(ra.sent, usize::from(CHUNKED_EVENT_COUNT));
    assert_eq!(rb.batches_received, 3);
    assert_eq!(store_a.page_limits.len(), 3);
    assert!(store_a
        .page_limits
        .iter()
        .all(|limit| *limit <= LAN_MAX_BATCH_EVENTS));
    Ok(())
}

#[tokio::test]
async fn rejected_envelope_is_reported_and_others_still_land() -> TestResult {
    let fx = Fixture::new()?;
    let (mut sa, mut sb) = fx.ready().await?;
    let mut store_a = FakeStore::new(
        DEVICE_A,
        vec![
            event(1, DEVICE_A, 1, 10)?,
            event(2, DEVICE_A, 1, 20)?,
            event(3, DEVICE_A, 1, 30)?,
        ],
    );
    let mut store_b = FakeStore::new(DEVICE_B, vec![]);
    store_b.reject_ids.insert(id_bytes(2));
    let (ra, rb) = tokio::join!(
        run_lan_bucket_sync(&mut sa, &mut store_a, a_id(), NOW_US),
        run_lan_bucket_sync(&mut sb, &mut store_b, b_id(), NOW_US)
    );
    let (ra, rb) = (ra?, rb?);
    assert_eq!((rb.inserted, rb.rejected), (2, 1));
    assert_eq!(ra.rejected_by_peer, 1);
    assert_eq!(store_b.events.len(), 2);
    assert!(!store_b.events.contains_key(&id_bytes(2)));
    Ok(())
}

#[tokio::test]
async fn fatal_ingest_failure_aborts_both_sides() -> TestResult {
    let fx = Fixture::new()?;
    let (mut sa, mut sb) = fx.ready().await?;
    let mut store_a = FakeStore::new(DEVICE_A, vec![event(1, DEVICE_A, 1, 10)?]);
    let mut store_b = FakeStore::new(DEVICE_B, vec![]);
    store_b.fatal_on_ingest = true;
    let (ra, rb) = tokio::join!(
        run_lan_bucket_sync(&mut sa, &mut store_a, a_id(), NOW_US),
        run_lan_bucket_sync(&mut sb, &mut store_b, b_id(), NOW_US)
    );
    assert!(matches!(rb, Err(LanSyncError::IngestFatal)));
    assert!(ra.is_err());
    Ok(())
}

#[tokio::test]
async fn sync_requires_a_completed_roster_exchange() -> TestResult {
    let fx = Fixture::new()?;
    let (mut sa, _sb) = fx.hello().await?;
    let mut store_a = FakeStore::new(DEVICE_A, vec![]);
    let result = run_lan_bucket_sync(&mut sa, &mut store_a, a_id(), NOW_US).await;
    assert!(matches!(result, Err(LanSyncError::RosterNotExchanged)));
    Ok(())
}

// --------------------------------------------------------- hostile peer (A)
// The honest side is device B (higher id, serves second); the hostile peer is session A.

fn summary_body(entries: Vec<LanBucketDigest>) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(encode_bucket_summary(&LanBucketSummary { entries })?)
}

fn request_body(bucket_ids: Vec<i64>) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(encode_bucket_request(&LanBucketRequest { bucket_ids })?)
}

fn batch_body(
    envelopes: Vec<Vec<u8>>,
    is_final: bool,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(encode_envelope_batch(&LanEnvelopeBatch {
        envelopes,
        is_final,
    })?)
}

async fn last_error_code(
    hostile: &mut LanSession,
    frames_before_error: usize,
) -> Result<LanErrorCode, Box<dyn std::error::Error>> {
    for _ in 0..frames_before_error {
        hostile.receive().await?;
    }
    let frame = hostile.receive().await?;
    assert_eq!(frame.kind, LanFrameKind::LanError);
    Ok(decode_error(&frame.body_cbor)?.code)
}

#[tokio::test]
async fn batch_without_summary_is_rejected() -> TestResult {
    let fx = Fixture::new()?;
    let (mut hostile, mut honest) = fx.ready().await?;
    let mut store = FakeStore::new(DEVICE_B, vec![]);
    let stray = event(9, DEVICE_A, 1, 5)?;
    hostile
        .send_body(
            LanFrameKind::LanEnvelopeBatch,
            batch_body(vec![envelope_of(&stray)], true)?,
        )
        .await?;
    let result = run_lan_bucket_sync(&mut honest, &mut store, b_id(), NOW_US).await;
    assert!(matches!(result, Err(LanSyncError::ProtocolViolation)));
    assert_eq!(store.ingest_calls, 0);
    assert_eq!(
        last_error_code(&mut hostile, 1).await?,
        LanErrorCode::SummaryRequired
    );
    Ok(())
}

#[tokio::test]
async fn request_outside_window_is_rejected() -> TestResult {
    let fx = Fixture::new()?;
    let (mut hostile, mut honest) = fx.ready().await?;
    let mut store = FakeStore::new(DEVICE_B, vec![]);
    hostile
        .send_body(LanFrameKind::LanBucketSummary, summary_body(vec![])?)
        .await?;
    hostile
        .send_body(
            LanFrameKind::LanBucketRequest,
            request_body(vec![FAR_OUTSIDE_BUCKET])?,
        )
        .await?;
    let result = run_lan_bucket_sync(&mut honest, &mut store, b_id(), NOW_US).await;
    assert!(matches!(result, Err(LanSyncError::ProtocolViolation)));
    assert_eq!(
        last_error_code(&mut hostile, 2).await?,
        LanErrorCode::RequestOutOfWindow
    );
    Ok(())
}

#[tokio::test]
async fn envelope_outside_requested_buckets_is_rejected() -> TestResult {
    let fx = Fixture::new()?;
    let (mut hostile, mut honest) = fx.ready().await?;
    let mut store = FakeStore::new(DEVICE_B, vec![]);
    let advertised = LanBucketDigest {
        bucket_id: NOW_BUCKET - 1,
        hash: [0x77; 32],
    };
    hostile
        .send_body(
            LanFrameKind::LanBucketSummary,
            summary_body(vec![advertised])?,
        )
        .await?;
    hostile
        .send_body(LanFrameKind::LanBucketRequest, request_body(vec![])?)
        .await?;
    let unrequested = event(9, DEVICE_A, 2, 5)?;
    hostile
        .send_body(
            LanFrameKind::LanEnvelopeBatch,
            batch_body(vec![envelope_of(&unrequested)], true)?,
        )
        .await?;
    let result = run_lan_bucket_sync(&mut honest, &mut store, b_id(), NOW_US).await;
    assert!(matches!(result, Err(LanSyncError::ProtocolViolation)));
    assert_eq!(store.ingest_calls, 0);
    assert_eq!(
        last_error_code(&mut hostile, 2).await?,
        LanErrorCode::EnvelopeNotRequested
    );
    Ok(())
}

#[tokio::test]
async fn replayed_batch_never_duplicates_an_event() -> TestResult {
    let fx = Fixture::new()?;
    let (mut hostile, mut honest) = fx.ready().await?;
    let mut store = FakeStore::new(DEVICE_B, vec![]);
    let advertised = LanBucketDigest {
        bucket_id: NOW_BUCKET - 1,
        hash: [0x77; 32],
    };
    let served = event(9, DEVICE_A, 1, 5)?;
    hostile
        .send_body(
            LanFrameKind::LanBucketSummary,
            summary_body(vec![advertised])?,
        )
        .await?;
    hostile
        .send_body(LanFrameKind::LanBucketRequest, request_body(vec![])?)
        .await?;
    hostile
        .send_body(
            LanFrameKind::LanEnvelopeBatch,
            batch_body(vec![envelope_of(&served)], false)?,
        )
        .await?;
    hostile
        .send_body(
            LanFrameKind::LanEnvelopeBatch,
            batch_body(vec![envelope_of(&served)], true)?,
        )
        .await?;
    let report = run_lan_bucket_sync(&mut honest, &mut store, b_id(), NOW_US).await?;
    assert_eq!((report.inserted, report.already_present), (1, 1));
    assert_eq!(report.batches_received, 2);
    assert_eq!(store.events.len(), 1);
    Ok(())
}

// ------------------------------------------------------------------ registry

#[tokio::test]
async fn newer_registration_for_same_device_closes_the_older_one() -> TestResult {
    let fx = Fixture::new()?;
    let (mut a1, _b1) = fx.connect().await?;
    let (a2, _b2) = fx.connect().await?;
    let registry = LanSessionRegistry::new();
    let first = registry.register(&a1);
    let second = registry.register(&a2);
    assert!(first.is_closed());
    assert!(!second.is_closed());
    assert_eq!(registry.active_count(), 1);
    let sent = a1.send(hello_frame(&a1)).await;
    assert_eq!(sent, Err(LanTransportError::SessionClosed));
    Ok(())
}

#[tokio::test]
async fn pending_receive_is_interrupted_when_a_newer_session_arrives() -> TestResult {
    let fx = Fixture::new()?;
    let (mut a1, _b1) = fx.connect().await?;
    let (a2, _b2) = fx.connect().await?;
    let registry = LanSessionRegistry::new();
    let _first = registry.register(&a1);
    let (received, _second) =
        tokio::time::timeout(Duration::from_secs(REGISTRY_DEADLINE_SECS), async {
            tokio::join!(a1.receive(), async {
                tokio::time::sleep(Duration::from_millis(REGISTRY_WAIT_MILLIS)).await;
                registry.register(&a2)
            })
        })
        .await?;
    assert!(matches!(received, Err(LanTransportError::SessionClosed)));
    Ok(())
}

#[tokio::test]
async fn dropping_a_stale_registration_keeps_the_current_one() -> TestResult {
    let fx = Fixture::new()?;
    let (a1, _b1) = fx.connect().await?;
    let (a2, _b2) = fx.connect().await?;
    let registry = LanSessionRegistry::new();
    let first = registry.register(&a1);
    let second = registry.register(&a2);
    drop(first);
    assert_eq!(registry.active_count(), 1);
    assert!(!second.is_closed());
    drop(second);
    assert_eq!(registry.active_count(), 0);
    Ok(())
}

// ------------------------------------------------------- repeated rounds per session

#[tokio::test]
async fn second_round_on_same_session_syncs_new_events() -> TestResult {
    let fx = Fixture::new()?;
    let (mut sa, mut sb) = fx.ready().await?;
    let mut store_a = FakeStore::new(DEVICE_A, vec![event(1, DEVICE_A, 2, 10)?]);
    let mut store_b = FakeStore::new(DEVICE_B, vec![]);
    let (ra, rb) = tokio::join!(
        run_lan_bucket_sync(&mut sa, &mut store_a, a_id(), NOW_US),
        run_lan_bucket_sync(&mut sb, &mut store_b, b_id(), NOW_US)
    );
    let (_first_a, first_b) = (ra?, rb?);
    assert_eq!(first_b.inserted, 1);
    let fresh = event(2, DEVICE_A, 1, 20)?;
    store_a
        .events
        .insert(fresh.event_id.as_bytes().to_vec(), fresh);
    let (ra, rb) = tokio::join!(
        run_lan_bucket_sync(&mut sa, &mut store_a, a_id(), NOW_US),
        run_lan_bucket_sync(&mut sb, &mut store_b, b_id(), NOW_US)
    );
    let (ra, rb) = (ra?, rb?);
    assert_eq!((rb.inserted, ra.sent), (1, 1));
    assert_eq!(store_b.events.len(), 2);
    Ok(())
}

#[tokio::test]
async fn closed_session_cannot_start_another_round() -> TestResult {
    let fx = Fixture::new()?;
    let (mut sa, mut sb) = fx.ready().await?;
    let mut store_a = FakeStore::new(DEVICE_A, vec![]);
    let mut store_b = FakeStore::new(DEVICE_B, vec![]);
    let (ra, rb) = tokio::join!(
        run_lan_bucket_sync(&mut sa, &mut store_a, a_id(), NOW_US),
        run_lan_bucket_sync(&mut sb, &mut store_b, b_id(), NOW_US)
    );
    let (_first_a, _first_b) = (ra?, rb?);
    sa.close_handle().close();
    let (ra, rb) = tokio::time::timeout(Duration::from_secs(REGISTRY_DEADLINE_SECS), async {
        tokio::join!(
            run_lan_bucket_sync(&mut sa, &mut store_a, a_id(), NOW_US),
            run_lan_bucket_sync(&mut sb, &mut store_b, b_id(), NOW_US)
        )
    })
    .await?;
    assert!(matches!(
        ra,
        Err(LanSyncError::Transport(LanTransportError::SessionClosed))
    ));
    assert!(rb.is_err());
    Ok(())
}

#[tokio::test]
async fn store_valve_error_aborts_with_clear_error_and_coarse_peer_code() -> TestResult {
    let fx = Fixture::new()?;
    let (mut sa, mut sb) = fx.ready().await?;
    let mut store_a = FakeStore::new(DEVICE_A, vec![event(1, DEVICE_A, 1, 10)?]);
    store_a.digests_error = Some(LanSyncStoreError::BucketTooLarge);
    let (result, peer_code) = tokio::join!(
        run_lan_bucket_sync(&mut sa, &mut store_a, a_id(), NOW_US),
        last_error_code(&mut sb, 0)
    );
    assert!(matches!(
        result,
        Err(LanSyncError::Store(LanSyncStoreError::BucketTooLarge))
    ));
    assert_eq!(peer_code?, LanErrorCode::Internal);
    Ok(())
}

// ------------------------------------------------- authorization and silence

const EXPIRED_NOW_US: i64 = NOW_US + 400 * 86_400 * 1_000_000;

async fn ready_with(
    fx: &Fixture,
    verifier_a: Arc<StaticRosterVerifier>,
    verifier_b: Arc<StaticRosterVerifier>,
) -> Result<(LanSession, LanSession), Box<dyn std::error::Error>> {
    let port = reserve_loopback_port().await?;
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let listener = OpenSslLanTransport
        .listen(
            LanTransportConfig {
                listen_address: address,
                mode: LanAddressMode::TestLoopback,
            },
            tls_materials(&fx.a),
            verifier_a,
        )
        .await?;
    let server = listener.accept();
    let client = OpenSslLanTransport.connect(
        LanPeerAddress {
            host: address.ip(),
            port,
        },
        LanAddressMode::TestLoopback,
        tls_materials(&fx.b),
        verifier_b,
    );
    let (server_session, client_session) = tokio::join!(server, client);
    let (mut server, mut client) = (server_session?, client_session?);
    client.send(hello_frame(&client)).await?;
    server.receive().await?;
    server.send(hello_frame(&server)).await?;
    client.receive().await?;
    let (from_client, from_server) = tokio::join!(
        server.exchange_roster_snapshot(&fx.snapshot),
        client.exchange_roster_snapshot(&fx.snapshot)
    );
    let _client_roster = from_client?;
    let _server_roster = from_server?;
    Ok((server, client))
}

/// Delegates to a `FakeStore`, but expires the verifier when the first page is requested.
struct TripwireStore {
    inner: FakeStore,
    verifier: Arc<StaticRosterVerifier>,
}

impl LanSyncStore for TripwireStore {
    fn bucket_digests(
        &mut self,
        first_bucket: i64,
        last_bucket: i64,
    ) -> Result<Vec<LanBucketDigest>, LanSyncStoreError> {
        self.inner.bucket_digests(first_bucket, last_bucket)
    }

    fn envelope_page(
        &mut self,
        request: &LanEnvelopePageRequest,
    ) -> Result<LanEnvelopePage, LanSyncStoreError> {
        self.verifier.set_now(EXPIRED_NOW_US);
        self.inner.envelope_page(request)
    }

    fn describe_envelope(&self, envelope: &[u8]) -> Result<LanEnvelopeMeta, LanIngestRejection> {
        self.inner.describe_envelope(envelope)
    }

    fn ingest_envelope(&mut self, envelope: &[u8]) -> Result<LanIngestOutcome, LanIngestRejection> {
        self.inner.ingest_envelope(envelope)
    }
}

#[tokio::test]
async fn revoked_peer_between_rounds_closes_session() -> TestResult {
    let fx = Fixture::new()?;
    let verifier_a = roster_verifier(fx.snapshot.clone());
    let verifier_b = roster_verifier(fx.snapshot.clone());
    let (mut sa, mut sb) = ready_with(&fx, verifier_a.clone(), verifier_b).await?;
    let mut store_a = FakeStore::new(DEVICE_A, vec![event(1, DEVICE_A, 1, 10)?]);
    let mut store_b = FakeStore::new(DEVICE_B, vec![event(2, DEVICE_B, 1, 20)?]);
    let (ra, rb) = tokio::join!(
        run_lan_bucket_sync(&mut sa, &mut store_a, a_id(), NOW_US),
        run_lan_bucket_sync(&mut sb, &mut store_b, b_id(), NOW_US)
    );
    assert!(ra.is_ok() && rb.is_ok());

    verifier_a.set_now(EXPIRED_NOW_US);
    let (ra, rb) = tokio::join!(
        run_lan_bucket_sync(&mut sa, &mut store_a, a_id(), NOW_US),
        run_lan_bucket_sync(&mut sb, &mut store_b, b_id(), NOW_US)
    );
    assert!(matches!(
        ra,
        Err(LanSyncError::Transport(
            LanTransportError::RosterVerificationFailed
        ))
    ));
    assert!(rb.is_err());
    Ok(())
}

#[tokio::test]
async fn silent_peer_ends_round_with_timeout_and_ingests_nothing() -> TestResult {
    let fx = Fixture::new()?;
    let (_silent_peer, mut sb) = fx.ready().await?;
    let mut store_b = FakeStore::new(DEVICE_B, vec![]);
    let read_timeout = atago_client_engine::constants::LAN_READ_TIMEOUT_SECS;
    let started = std::time::Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(read_timeout + 30),
        run_lan_bucket_sync(&mut sb, &mut store_b, b_id(), NOW_US),
    )
    .await?;
    assert!(matches!(
        result,
        Err(LanSyncError::Transport(LanTransportError::Timeout))
    ));
    assert!(started.elapsed() >= Duration::from_secs(read_timeout - 1));
    assert_eq!(store_b.ingest_calls, 0);
    assert!(store_b.events.is_empty());
    Ok(())
}

#[tokio::test]
async fn revoked_peer_mid_round_stops_ingest() -> TestResult {
    let fx = Fixture::new()?;
    let verifier_a = roster_verifier(fx.snapshot.clone());
    let verifier_b = roster_verifier(fx.snapshot.clone());
    let (mut sa, mut sb) = ready_with(&fx, verifier_a.clone(), verifier_b).await?;
    // Device A has the lower id, so it serves first and trips the verifier on its first page.
    let mut store_a = TripwireStore {
        inner: FakeStore::new(DEVICE_A, vec![event(1, DEVICE_A, 1, 10)?]),
        verifier: verifier_a,
    };
    let mut store_b = FakeStore::new(DEVICE_B, vec![event(2, DEVICE_B, 1, 20)?]);
    let (ra, rb) = tokio::join!(
        run_lan_bucket_sync(&mut sa, &mut store_a, a_id(), NOW_US),
        run_lan_bucket_sync(&mut sb, &mut store_b, b_id(), NOW_US)
    );
    assert!(
        matches!(
            ra,
            Err(LanSyncError::Transport(
                LanTransportError::SessionClosed
            ))
        ),
        "A must stop with SessionClosed once its verifier expires (frame-boundary check), got {ra:?}"
    );
    assert_eq!(
        store_a.inner.ingest_calls, 0,
        "no event of a revoked peer may be ingested"
    );
    assert!(rb.is_err());
    assert_eq!(
        store_b.ingest_calls, 0,
        "B must receive nothing from A once A stopped serving"
    );
    assert_eq!(store_b.events.len(), 1, "B must keep only its own event");
    Ok(())
}

/// The verifier expires after `receive` passed its pre-read check but before the frame arrives.
/// ADR-0144 section 2.5: a frame from a peer that is no longer authorized must be dropped.
#[tokio::test]
async fn frame_arriving_after_peer_lost_authorization_is_dropped() -> TestResult {
    let fx = Fixture::new()?;
    let verifier_a = roster_verifier(fx.snapshot.clone());
    let verifier_b = roster_verifier(fx.snapshot.clone());
    let (mut sa, mut sb) = ready_with(&fx, verifier_a, verifier_b.clone()).await?;
    // The first branch is polled first: it passes the pre-read check and then waits for a frame.
    let (received, sent) = tokio::join!(sb.receive(), async {
        verifier_b.set_now(EXPIRED_NOW_US);
        sa.send_body(LanFrameKind::LanBucketRequest, vec![0xa0])
            .await
    });
    sent?;
    assert!(
        matches!(received, Err(LanTransportError::SessionClosed)),
        "a frame from a peer that lost authorization must be dropped, got {received:?}"
    );
    Ok(())
}

#[tokio::test]
async fn receiving_more_than_the_bucket_cap_is_refused_with_batch_too_large() -> TestResult {
    let fx = Fixture::new()?;
    let (mut hostile, mut honest) = fx.ready().await?;
    let mut store = FakeStore::new(DEVICE_B, vec![]);
    let cap = atago_client_engine::LAN_BUCKET_MAX_EVENTS;
    let batch_limit = atago_client_engine::constants::LAN_MAX_BATCH_EVENTS;
    let advertised = LanBucketDigest {
        bucket_id: NOW_BUCKET - 1,
        hash: [0x77; 32],
    };
    let (result, refused) = tokio::join!(
        run_lan_bucket_sync(&mut honest, &mut store, b_id(), NOW_US),
        async {
            let outcome: Result<LanFrame, Box<dyn std::error::Error>> = async {
                hostile
                    .send_body(
                        LanFrameKind::LanBucketSummary,
                        summary_body(vec![advertised])?,
                    )
                    .await?;
                hostile
                    .send_body(LanFrameKind::LanBucketRequest, request_body(vec![])?)
                    .await?;
                // The honest side's own summary and request frames.
                hostile.receive().await?;
                hostile.receive().await?;
                let total = cap + 1;
                let mut sent = 0usize;
                let mut next_id: u16 = 1;
                loop {
                    let count = (total - sent).min(batch_limit);
                    let mut envelopes = Vec::with_capacity(count);
                    for _ in 0..count {
                        envelopes.push(envelope_of(&event(
                            next_id,
                            DEVICE_A,
                            1,
                            i64::from(next_id),
                        )?));
                        next_id += 1;
                    }
                    sent += count;
                    hostile
                        .send_body(
                            LanFrameKind::LanEnvelopeBatch,
                            batch_body(envelopes, false)?,
                        )
                        .await?;
                    let frame = hostile.receive().await?;
                    if frame.kind == LanFrameKind::LanError {
                        break Ok(frame);
                    }
                    if sent >= total {
                        break Err("the flood was never refused".into());
                    }
                }
            }
            .await;
            let _ = hostile.abort().await;
            outcome
        }
    );
    assert!(matches!(result, Err(LanSyncError::ProtocolViolation)));
    let frame = refused?;
    let error = atago_client_engine::lan_frames::decode_error(&frame.body_cbor)?;
    assert_eq!(error.code, LanErrorCode::BatchTooLarge);
    assert!(
        store.ingest_calls > 0 && store.ingest_calls <= cap,
        "ingested {} events, cap is {cap}",
        store.ingest_calls
    );
    Ok(())
}

#[tokio::test]
async fn close_all_closes_registered_sessions_and_frees_the_slot() -> TestResult {
    let fx = Fixture::new()?;
    let (mut a1, _b1) = fx.connect().await?;
    let registry = LanSessionRegistry::new();
    let registration = registry.register(&a1);
    assert!(!registration.is_closed());
    registry.close_all();
    assert!(registration.is_closed());
    assert_eq!(registry.active_count(), 0);
    let sent = a1.send(hello_frame(&a1)).await;
    assert_eq!(sent, Err(LanTransportError::SessionClosed));
    Ok(())
}
