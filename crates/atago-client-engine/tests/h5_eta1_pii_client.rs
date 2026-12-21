//! Integration tests for `H5-eta1`: `PiiRamIndex`, Jalur A PII sync, `RecoveryDrainOnly`
//! `upload_only: true` drain, `LanPiiSyncBatch`, and extended canonical `lan_hello`.
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use atago_client_engine::lan_hello::{
    decode_hello_body, decode_hello_payload, encode_hello_payload, LanHelloError, LanHelloPayload,
    LAN_PII_SYNC_V1,
};
use atago_client_engine::pii_lan::{
    apply_lan_pii_batch, decode_lan_pii_batch, encode_lan_pii_batch, LanPiiApplyContext,
    LanPiiError, LanPiiSyncBatch,
};
use atago_client_engine::pii_ram_index::PiiRamIndex;
use atago_client_engine::pii_sync::{
    decode_pii_sync_response, drain_pii_outbox_non_blocking, sync_pii_jalur_a,
    sync_pii_recovery_drain, PiiDrainOutcome, PiiSyncContext, PiiSyncError, PiiSyncTransport,
};
use atago_core::argon2id::KdfParams;
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_PUBKEY_LEN, ED25519_SEED_LEN,
    ED25519_SIG_LEN, IDLE_LOCK_TIMEOUT_SECS, KDF_MIN_M_COST_KIB, KDF_MIN_P_COST, KDF_MIN_T_COST,
    KDF_SECRET_LEN, KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA,
    KEY_TENANT_ID, MICROS_PER_SEC, MLDSA65_SEED_LEN, PII_ERASE_ACTION, PII_UPSERT_ACTION, UUID_LEN,
    VAULT_DEK_LEN,
};
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::{ActorId, DeviceId};
use atago_core::pii_envelope::{
    encode_envelope, encode_tombstone, envelope_hash, envelope_preimage, frame_envelope,
    tombstone_preimage, verify, PiiActor, PiiBody, PiiCert, PiiChannel, PiiDevice, PiiEnvelope,
    PiiRejectCode, PiiServerKey, PiiTombstone, PiiTrust, ServerKeyState,
};
use atago_core::pin_attempt_store::{PinAttemptStore, StoredPinState};
use atago_core::ports::{DeviceSecretPort, EntropyPort};
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareMldsa65DeviceSigner};
use atago_core::vault_blob::{seal_vault, VaultContext};
use atago_core::vault_gate::SubmitPinOutcome;
use atago_core::vault_unlock::VaultSession;
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::pii_store::{PiiStoreError, StoredPartyPii};
use atago_vault_sql::vault_recovery_sql::RecoveryVaultDb;
use atago_zstd_frame::{DICT_ID_V1, FRAME_MAGIC};
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type TestGuardedDb = GuardedDb<SoftwareEd25519ActorSigner, SoftwareMldsa65DeviceSigner>;

const DEK_MAIN: [u8; VAULT_DEK_LEN] = [0x44; VAULT_DEK_LEN];
const TEST_PIN: &[u8] = b"246810";
const TENANT_ID: [u8; UUID_LEN] = [0x11; UUID_LEN];
const DEVICE_A: [u8; UUID_LEN] = [0x21; UUID_LEN];
const OWNER_ID: [u8; UUID_LEN] = [0x31; UUID_LEN];
const PARTY_1: [u8; UUID_LEN] = [0x41; UUID_LEN];
const PARTY_2: [u8; UUID_LEN] = [0x42; UUID_LEN];
const PARTY_3: [u8; UUID_LEN] = [0x43; UUID_LEN];
const KEY_1: [u8; UUID_LEN] = [0x51; UUID_LEN];
const KEY_2: [u8; UUID_LEN] = [0x52; UUID_LEN];
const NOW_US: i64 = 1_765_000_000_000_000;
const PII_NAME: &str = "Warung Contoh";
const PII_PHONE: &str = "0800-0000-0000";

struct TempDb(PathBuf);

impl TempDb {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("atago_h5e1_{tag}_{}_{n}.db", std::process::id()));
        cleanup_path(&path);
        Self(path)
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        cleanup_path(&self.0);
    }
}

fn cleanup_path(path: &Path) {
    let base = path.to_string_lossy();
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let _ = std::fs::remove_file(format!("{base}{suffix}"));
    }
}

struct MemStore(StoredPinState);
impl PinAttemptStore for MemStore {
    fn load(&self) -> Result<StoredPinState, DomainError> {
        Ok(self.0)
    }
    fn persist(&mut self, failures: u8) -> Result<(), DomainError> {
        self.0 = StoredPinState::Provisioned { failures };
        Ok(())
    }
}

struct TestSecret;
impl DeviceSecretPort for TestSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new([0x5A; KDF_SECRET_LEN]))
    }
}

struct TestEntropy(u8);
impl EntropyPort for TestEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        for b in out.iter_mut() {
            self.0 = self.0.wrapping_add(7);
            *b = self.0;
        }
        Ok(())
    }
}

fn t(secs: u64) -> MonotonicMicros {
    MonotonicMicros(MICROS_PER_SEC + secs)
}

fn open_guarded(
    path: &Path,
) -> Result<(VaultSession<MemStore>, TestGuardedDb), Box<dyn std::error::Error>> {
    let ctx = VaultContext {
        device_id: &DEVICE_A,
        tenant_id: &TENANT_ID,
    };
    let params = KdfParams::new(KDF_MIN_M_COST_KIB, KDF_MIN_T_COST, KDF_MIN_P_COST)?;
    let blob = seal_vault(
        &DEK_MAIN,
        TEST_PIN,
        &ctx,
        params,
        &TestSecret,
        &mut TestEntropy(5),
    )?;
    let mut session = VaultSession::open(
        MemStore(StoredPinState::NotProvisioned),
        IDLE_LOCK_TIMEOUT_SECS,
    )?;
    let outcome = session.unlock_with_pin(blob.as_bytes(), TEST_PIN, &ctx, &TestSecret, t(0))?;
    assert_eq!(outcome, SubmitPinOutcome::Unlocked);
    let device_id = DeviceId::from_bytes(DEVICE_A);
    let actor = SoftwareEd25519ActorSigner::new(
        ActorId::from_bytes(OWNER_ID),
        Zeroizing::new([0x61; ED25519_SEED_LEN]),
    );
    let mldsa =
        SoftwareMldsa65DeviceSigner::new(device_id, Zeroizing::new([0x81; MLDSA65_SEED_LEN]))?;
    let gdb = GuardedDb::open(path, &mut session, device_id, actor, mldsa, t(0))?;
    Ok((session, gdb))
}

struct FixtureKeys {
    device: SigningKey,
    owner: SigningKey,
    server1: SigningKey,
    server2: SigningKey,
    cert_cbor: Vec<u8>,
    cert_sig: [u8; ED25519_SIG_LEN],
}

impl FixtureKeys {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let device = SigningKey::from_bytes(&[0xA1; 32]);
        let owner = SigningKey::from_bytes(&[0xA2; 32]);
        let server1 = SigningKey::from_bytes(&[0xA3; 32]);
        let server2 = SigningKey::from_bytes(&[0xA4; 32]);
        let cert_cbor = encode(&CborValue::Map(vec![
            (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
            (KEY_TENANT_ID, CborValue::Bytes(&TENANT_ID)),
            (KEY_ACTOR_ID, CborValue::Bytes(&OWNER_ID)),
            (
                KEY_ACTIONS,
                CborValue::TextList(vec![PII_UPSERT_ACTION, PII_ERASE_ACTION]),
            ),
            (KEY_NOT_BEFORE, CborValue::Uint(1)),
            (KEY_NOT_AFTER, CborValue::Uint(2_000_000_000_000_000)),
        ]))?;
        let mut preimage = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_cbor.len());
        preimage.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
        preimage.extend_from_slice(&cert_cbor);
        let cert_sig = owner.sign(&preimage).to_bytes();
        Ok(Self {
            device,
            owner,
            server1,
            server2,
            cert_cbor,
            cert_sig,
        })
    }

    fn sign_envelope(
        &self,
        party_ref: [u8; UUID_LEN],
        nonce: u8,
        occurred_at: i64,
        body: PiiBody,
    ) -> Result<(Vec<u8>, [u8; 32]), Box<dyn std::error::Error>> {
        let mut env = PiiEnvelope {
            tenant_id: TENANT_ID,
            device_id: DEVICE_A,
            actor_id: OWNER_ID,
            party_ref,
            nonce_128: [nonce; 16],
            occurred_at,
            body,
            sig_device: [0u8; ED25519_SIG_LEN],
            sig_actor: [0u8; ED25519_SIG_LEN],
        };
        let preimage = envelope_preimage(&env).map_err(|e| format!("{e}"))?;
        env.sig_device = self.device.sign(&preimage).to_bytes();
        env.sig_actor = self.owner.sign(&preimage).to_bytes();
        Ok((
            encode_envelope(&env).map_err(|e| format!("{e}"))?,
            envelope_hash(&preimage),
        ))
    }

    fn sign_tombstone(
        &self,
        party_ref: [u8; UUID_LEN],
        nonce: u8,
        erased_at: i64,
        server_key_id: [u8; UUID_LEN],
        server_key: &SigningKey,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let (erase_cbor, erase_hash) =
            self.sign_envelope(party_ref, nonce, erased_at, PiiBody::Erase)?;
        let mut t = PiiTombstone {
            tenant_id: TENANT_ID,
            party_ref,
            erase_envelope_hash: erase_hash,
            erased_at,
            server_key_id,
            erase_envelope_cbor: erase_cbor,
            sig_server: [0u8; ED25519_SIG_LEN],
        };
        t.sig_server = server_key.sign(&tombstone_preimage(&t)).to_bytes();
        encode_tombstone(&t).map_err(|e| format!("{e}").into())
    }
}

struct MockTransport {
    responses: Vec<Result<Vec<u8>, PiiSyncError>>,
    requests: Vec<Vec<u8>>,
}

impl PiiSyncTransport for MockTransport {
    fn post_pii_sync(&mut self, request_cbor: &[u8]) -> Result<Vec<u8>, PiiSyncError> {
        self.requests.push(request_cbor.to_vec());
        if self.responses.is_empty() {
            return Err(PiiSyncError::TransportFailed);
        }
        self.responses.remove(0)
    }
}

fn server_key_cbor<'a>(
    id: &'a [u8; 16],
    pub_key: &'a [u8; ED25519_PUBKEY_LEN],
    state: &'a str,
) -> Vec<(&'a str, CborValue<'a>)> {
    vec![
        ("key_id", CborValue::Bytes(id)),
        ("ed25519_pub", CborValue::Bytes(pub_key)),
        ("state", CborValue::Text(state)),
    ]
}

#[test]
fn ram_index_search_zeroize_and_redacted_debug() -> TestResult {
    let keys = FixtureKeys::new()?;
    let (cbor1, h1) = keys.sign_envelope(
        PARTY_1,
        1,
        NOW_US,
        PiiBody::Upsert {
            display_name: PII_NAME.to_owned(),
            contact_phone: Some(PII_PHONE.to_owned()),
        },
    )?;
    let (cbor2, h2) = keys.sign_envelope(
        PARTY_2,
        2,
        NOW_US,
        PiiBody::Upsert {
            display_name: "Toko Jaya".to_owned(),
            contact_phone: Some("0811-2222-3333".to_owned()),
        },
    )?;
    let rows = vec![
        StoredPartyPii {
            tenant_id: TENANT_ID,
            party_ref: PARTY_2,
            version_occurred_at_us: NOW_US,
            version_hash: h2,
            envelope: cbor2,
        },
        StoredPartyPii {
            tenant_id: TENANT_ID,
            party_ref: PARTY_1,
            version_occurred_at_us: NOW_US,
            version_hash: h1,
            envelope: cbor1,
        },
    ];
    let mut index = PiiRamIndex::new();
    index
        .rebuild_from_store(&rows)
        .map_err(|e| format!("{e}"))?;
    assert_eq!(index.len(), 2);

    let hits = index.search("warung", 10);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits.first().map(|h| h.party_ref), Some(PARTY_1));
    assert_eq!(
        hits.first().map(|h| h.display_name.as_str()),
        Some(PII_NAME)
    );

    let dbg_index = format!("{index:?}");
    let dbg_hit = format!("{hits:?}");
    assert!(!dbg_index.contains(PII_NAME));
    assert!(!dbg_hit.contains(PII_NAME));
    assert!(!dbg_hit.contains(PII_PHONE));

    assert!(index.remove_party(&PARTY_1));
    assert!(index.search("warung", 10).is_empty());

    index.clear_and_zeroize();
    assert!(index.is_empty());
    Ok(())
}

#[test]
fn jalur_a_sync_acks_rejects_pulls_and_advances_seq() -> TestResult {
    let db = TempDb::new("jalur_a");
    let (mut session, mut gdb) = open_guarded(&db.0)?;
    let keys = FixtureKeys::new()?;
    let devices = [PiiDevice {
        device_id: DEVICE_A,
        ed25519_pub: keys.device.verifying_key().to_bytes(),
        active: true,
    }];
    let actors = [PiiActor {
        actor_id: OWNER_ID,
        ed25519_pub: keys.owner.verifying_key().to_bytes(),
        active: true,
        is_owner: true,
    }];
    let certs = [PiiCert {
        subject_actor_id: OWNER_ID,
        cert_cbor: &keys.cert_cbor,
        owner_sig: &keys.cert_sig,
        revoked: false,
    }];
    let owner_pubs = [keys.owner.verifying_key().to_bytes()];
    let trust = PiiTrust {
        tenant_id: TENANT_ID,
        channel: PiiChannel::JalurA,
        devices: &devices,
        actors: &actors,
        certs: &certs,
        owner_pubs: &owner_pubs,
        server_keys: &[],
    };

    let (up_ack_cbor, up_ack_hash) = keys.sign_envelope(
        PARTY_1,
        10,
        NOW_US,
        PiiBody::Upsert {
            display_name: "Lokal Ack".to_owned(),
            contact_phone: None,
        },
    )?;
    let (up_stale_cbor, up_stale_hash) = keys.sign_envelope(
        PARTY_2,
        11,
        NOW_US,
        PiiBody::Upsert {
            display_name: "Lokal Stale".to_owned(),
            contact_phone: None,
        },
    )?;
    let v_ack = verify(&up_ack_cbor, &trust, NOW_US).map_err(|e| format!("{e}"))?;
    let v_stale = verify(&up_stale_cbor, &trust, NOW_US).map_err(|e| format!("{e}"))?;
    gdb.enqueue_local_pii_upsert(&mut session, t(1), &v_ack, &up_ack_cbor)?;
    gdb.enqueue_local_pii_upsert(&mut session, t(2), &v_stale, &up_stale_cbor)?;

    let (pull_cbor, _) = keys.sign_envelope(
        PARTY_1,
        12,
        NOW_US + 10,
        PiiBody::Upsert {
            display_name: PII_NAME.to_owned(),
            contact_phone: Some(PII_PHONE.to_owned()),
        },
    )?;
    let pull_frame = frame_envelope(&pull_cbor).map_err(|e| format!("{e}"))?;
    let tomb_cbor = keys.sign_tombstone(PARTY_3, 13, NOW_US + 20, KEY_1, &keys.server1)?;
    let s1_pub = keys.server1.verifying_key().to_bytes();

    let resp_bytes = encode(&CborValue::Map(vec![
        (
            "uploads",
            CborValue::MapList(vec![
                vec![
                    ("envelope_hash", CborValue::Bytes(&up_ack_hash)),
                    ("outcome", CborValue::Text("APPLIED")),
                    ("sync_seq", CborValue::Uint(1)),
                ],
                vec![
                    ("envelope_hash", CborValue::Bytes(&up_stale_hash)),
                    ("outcome", CborValue::Text("REJECTED")),
                    ("reject_code", CborValue::Text("STALE_VERSION")),
                ],
            ]),
        ),
        (
            "items",
            CborValue::MapList(vec![
                vec![
                    ("kind", CborValue::Text("ACTIVE")),
                    ("sync_seq", CborValue::Uint(2)),
                    ("party_ref", CborValue::Bytes(&PARTY_1)),
                    ("envelope_frame", CborValue::Bytes(&pull_frame)),
                ],
                vec![
                    ("kind", CborValue::Text("TOMBSTONE")),
                    ("sync_seq", CborValue::Uint(3)),
                    ("party_ref", CborValue::Bytes(&PARTY_3)),
                    ("erased_at_us", CborValue::Uint(u64::try_from(NOW_US + 20)?)),
                    ("tombstone", CborValue::Bytes(&tomb_cbor)),
                ],
            ]),
        ),
        ("next_seq", CborValue::Uint(3)),
        ("has_more", CborValue::Uint(0)),
        (
            "server_verify_keys",
            CborValue::MapList(vec![server_key_cbor(&KEY_1, &s1_pub, "ACTIVE")]),
        ),
    ]))?;

    let mut transport = MockTransport {
        responses: vec![Ok(resp_bytes), Ok(FRAME_MAGIC.to_vec())],
        requests: Vec::new(),
    };
    let mut ram = PiiRamIndex::new();
    let ctx = PiiSyncContext {
        trust: &trust,
        now_mono: t(3),
        now_wall_us: NOW_US + 30,
        limit: 16,
    };
    let report = sync_pii_jalur_a(&mut gdb, &mut session, &mut ram, &mut transport, &ctx)?;
    assert_eq!(report.uploaded_acked, 1);
    assert_eq!(report.uploaded_rejected_permanent, 1);
    assert_eq!(report.applied_upserts, 1);
    assert_eq!(report.applied_tombstones, 1);
    assert_eq!(report.verify_keys_updated, 1);
    assert_eq!(gdb.read_pii_sync_seq()?, 3);
    assert_eq!(gdb.pii_outbox_drain_status(&TENANT_ID)?.pending_count, 0);
    assert_eq!(
        gdb.pii_outbox_drain_status(&TENANT_ID)?
            .permanent_failed_count,
        1
    );
    assert!(gdb.has_party_tombstone(&TENANT_ID, &PARTY_3)?);
    assert_eq!(ram.search("Warung", 10).len(), 1);
    assert!(ram.search("Stale", 10).is_empty());

    // Compressed response (`AGZ\x01`) rejected fail-closed.
    assert_eq!(
        decode_pii_sync_response(&FRAME_MAGIC).err(),
        Some(PiiSyncError::CompressionForbidden)
    );
    Ok(())
}

#[test]
fn recovery_drain_upload_only_enforces_no_active_and_non_blocking_error() -> TestResult {
    let db = TempDb::new("drain");
    let keys = FixtureKeys::new()?;
    let s1_pub = keys.server1.verifying_key().to_bytes();
    let server_keys = [PiiServerKey {
        key_id: KEY_1,
        ed25519_pub: s1_pub,
        state: ServerKeyState::Active,
    }];
    let devices = [PiiDevice {
        device_id: DEVICE_A,
        ed25519_pub: keys.device.verifying_key().to_bytes(),
        active: true,
    }];
    let actors = [PiiActor {
        actor_id: OWNER_ID,
        ed25519_pub: keys.owner.verifying_key().to_bytes(),
        active: true,
        is_owner: true,
    }];
    let certs = [PiiCert {
        subject_actor_id: OWNER_ID,
        cert_cbor: &keys.cert_cbor,
        owner_sig: &keys.cert_sig,
        revoked: false,
    }];
    let owner_pubs = [keys.owner.verifying_key().to_bytes()];
    let trust = PiiTrust {
        tenant_id: TENANT_ID,
        channel: PiiChannel::JalurA,
        devices: &devices,
        actors: &actors,
        certs: &certs,
        owner_pubs: &owner_pubs,
        server_keys: &server_keys,
    };

    let (up_cbor, up_hash) = keys.sign_envelope(
        PARTY_1,
        20,
        NOW_US,
        PiiBody::Upsert {
            display_name: PII_NAME.to_owned(),
            contact_phone: Some(PII_PHONE.to_owned()),
        },
    )?;
    let frame = frame_envelope(&up_cbor).map_err(|e| format!("{e}"))?;
    let tomb_cbor = keys.sign_tombstone(PARTY_2, 21, NOW_US + 5, KEY_1, &keys.server1)?;

    {
        let (mut session, mut gdb) = open_guarded(&db.0)?;
        let verified = verify(&up_cbor, &trust, NOW_US).map_err(|e| format!("{e}"))?;
        gdb.enqueue_local_pii_upsert(&mut session, t(1), &verified, &up_cbor)?;
        gdb.upsert_pii_verify_keys(&mut session, t(2), &TENANT_ID, &server_keys)?;
    }

    let mut recovery_db = RecoveryVaultDb::open(&db.0, &DEK_MAIN)?;
    let _ = recovery_db.purge_for_recovery_drain()?;
    let mut ram = PiiRamIndex::new();
    ram.apply_upsert(PARTY_1, PII_NAME.to_owned(), None, NOW_US, up_hash);

    // Server violating `upload_only: true` by returning Active must fail closed.
    let bad_resp = encode(&CborValue::Map(vec![
        ("uploads", CborValue::MapList(vec![])),
        (
            "items",
            CborValue::MapList(vec![vec![
                ("kind", CborValue::Text("ACTIVE")),
                ("sync_seq", CborValue::Uint(1)),
                ("party_ref", CborValue::Bytes(&PARTY_1)),
                ("envelope_frame", CborValue::Bytes(&frame)),
            ]]),
        ),
        ("next_seq", CborValue::Uint(1)),
        ("has_more", CborValue::Uint(0)),
        ("server_verify_keys", CborValue::MapList(vec![])),
    ]))?;
    let mut bad_transport = MockTransport {
        responses: vec![Ok(bad_resp)],
        requests: Vec::new(),
    };
    let err = sync_pii_recovery_drain(&mut recovery_db, &mut ram, &mut bad_transport, &trust, 16);
    assert_eq!(err, Err(PiiSyncError::UnexpectedActiveItemInDrain));
    assert!(ram.is_empty());

    // Valid drain response: ACK outbox + apply tombstone.
    let ok_resp = encode(&CborValue::Map(vec![
        (
            "uploads",
            CborValue::MapList(vec![vec![
                ("envelope_hash", CborValue::Bytes(&up_hash)),
                ("outcome", CborValue::Text("NOOP")),
            ]]),
        ),
        (
            "items",
            CborValue::MapList(vec![vec![
                ("kind", CborValue::Text("TOMBSTONE")),
                ("sync_seq", CborValue::Uint(2)),
                ("party_ref", CborValue::Bytes(&PARTY_2)),
                ("erased_at_us", CborValue::Uint(u64::try_from(NOW_US + 5)?)),
                ("tombstone", CborValue::Bytes(&tomb_cbor)),
            ]]),
        ),
        ("next_seq", CborValue::Uint(2)),
        ("has_more", CborValue::Uint(0)),
        ("server_verify_keys", CborValue::MapList(vec![])),
    ]))?;
    let mut ok_transport = MockTransport {
        responses: vec![Ok(ok_resp)],
        requests: Vec::new(),
    };
    let outcome =
        drain_pii_outbox_non_blocking(&mut recovery_db, &mut ram, &mut ok_transport, &trust, 16);
    match outcome {
        PiiDrainOutcome::Drained(report) => {
            assert_eq!(report.uploaded_acked, 1);
            assert_eq!(report.applied_tombstones, 1);
            assert_eq!(report.applied_upserts, 0);
        }
        PiiDrainOutcome::Failed(e) => return Err(e.into()),
    }
    assert!(recovery_db
        .pii_outbox_drain_status(&TENANT_ID)?
        .is_drained());

    // Non-blocking error wrapper returns `Failed` separately.
    let mut failing_transport = MockTransport {
        responses: vec![Err(PiiSyncError::TransportFailed)],
        requests: Vec::new(),
    };
    assert_eq!(
        drain_pii_outbox_non_blocking(
            &mut recovery_db,
            &mut ram,
            &mut failing_transport,
            &trust,
            16
        ),
        PiiDrainOutcome::Failed(PiiSyncError::TransportFailed)
    );
    Ok(())
}

#[test]
fn lan_pii_batch_historical_tombstone_anti_resurrection_and_hello() -> TestResult {
    // 1. Extended `lan_hello` canonical combinations (`N-01`).
    let both = LanHelloPayload {
        dict_ids: vec![DICT_ID_V1],
        pii_sync_v: Some(LAN_PII_SYNC_V1),
    };
    let encoded = encode_hello_payload(&both)?;
    assert_eq!(decode_hello_payload(&encoded), Ok(both));
    assert_eq!(decode_hello_body(&encoded), Ok(vec![DICT_ID_V1]));
    let only_pii = LanHelloPayload {
        dict_ids: Vec::new(),
        pii_sync_v: Some(LAN_PII_SYNC_V1),
    };
    assert_eq!(
        decode_hello_payload(&encode_hello_payload(&only_pii)?),
        Ok(only_pii)
    );
    assert_eq!(
        encode_hello_payload(&LanHelloPayload {
            dict_ids: Vec::new(),
            pii_sync_v: Some(0),
        }),
        Err(LanHelloError::InvalidBody)
    );

    // 2. Two-device LAN exchange with rotated VerifyOnly key and inactive device/cert.
    let db_b = TempDb::new("lan_b");
    let (mut session_b, mut gdb_b) = open_guarded(&db_b.0)?;
    let keys = FixtureKeys::new()?;
    let s1_pub = keys.server1.verifying_key().to_bytes();
    let s2_pub = keys.server2.verifying_key().to_bytes();

    // Device B initially has active PII for PARTY_1.
    let (upsert_cbor, _) = keys.sign_envelope(
        PARTY_1,
        30,
        NOW_US,
        PiiBody::Upsert {
            display_name: PII_NAME.to_owned(),
            contact_phone: Some(PII_PHONE.to_owned()),
        },
    )?;
    let active_devices = [PiiDevice {
        device_id: DEVICE_A,
        ed25519_pub: keys.device.verifying_key().to_bytes(),
        active: true,
    }];
    let active_actors = [PiiActor {
        actor_id: OWNER_ID,
        ed25519_pub: keys.owner.verifying_key().to_bytes(),
        active: true,
        is_owner: true,
    }];
    let active_certs = [PiiCert {
        subject_actor_id: OWNER_ID,
        cert_cbor: &keys.cert_cbor,
        owner_sig: &keys.cert_sig,
        revoked: false,
    }];
    let owner_pubs = [keys.owner.verifying_key().to_bytes()];
    let trust_live = PiiTrust {
        tenant_id: TENANT_ID,
        channel: PiiChannel::Lan,
        devices: &active_devices,
        actors: &active_actors,
        certs: &active_certs,
        owner_pubs: &owner_pubs,
        server_keys: &[],
    };
    let mut ram_b = PiiRamIndex::new();
    let initial_batch = LanPiiSyncBatch {
        active_frames: vec![frame_envelope(&upsert_cbor).map_err(|e| format!("{e}"))?],
        tombstones: Vec::new(),
        verify_keys: vec![PiiServerKey {
            key_id: KEY_1,
            ed25519_pub: s1_pub,
            state: ServerKeyState::Active,
        }],
    };
    let wire = encode_lan_pii_batch(&initial_batch)?;
    let decoded_batch = decode_lan_pii_batch(&wire)?;
    let apply_live = LanPiiApplyContext {
        trust: &trust_live,
        now_mono: t(1),
        now_wall_us: NOW_US,
    };
    let r1 = apply_lan_pii_batch(
        &mut gdb_b,
        &mut session_b,
        &mut ram_b,
        &apply_live,
        &decoded_batch,
    )?;
    assert_eq!(r1.upserts_applied, 1);
    assert_eq!(ram_b.search("warung", 10).len(), 1);

    // Historical tombstone signed 1 year ago with rotated VerifyOnly key, inactive device/cert.
    let one_year_ago = NOW_US - 31_536_000_000_000;
    let old_tombstone = keys.sign_tombstone(PARTY_1, 31, one_year_ago, KEY_1, &keys.server1)?;
    let inactive_devices = [PiiDevice {
        device_id: DEVICE_A,
        ed25519_pub: keys.device.verifying_key().to_bytes(),
        active: false,
    }];
    let inactive_certs = [PiiCert {
        subject_actor_id: OWNER_ID,
        cert_cbor: &keys.cert_cbor,
        owner_sig: &keys.cert_sig,
        revoked: true,
    }];
    let trust_hist = PiiTrust {
        tenant_id: TENANT_ID,
        channel: PiiChannel::Lan,
        devices: &inactive_devices,
        actors: &active_actors,
        certs: &inactive_certs,
        owner_pubs: &owner_pubs,
        server_keys: &[],
    };
    let tomb_batch = LanPiiSyncBatch {
        active_frames: Vec::new(),
        tombstones: vec![old_tombstone],
        verify_keys: vec![
            PiiServerKey {
                key_id: KEY_1,
                ed25519_pub: s1_pub,
                state: ServerKeyState::VerifyOnly,
            },
            PiiServerKey {
                key_id: KEY_2,
                ed25519_pub: s2_pub,
                state: ServerKeyState::Active,
            },
        ],
    };
    let r2 = apply_lan_pii_batch(
        &mut gdb_b,
        &mut session_b,
        &mut ram_b,
        &LanPiiApplyContext {
            trust: &trust_hist,
            now_mono: t(2),
            now_wall_us: NOW_US,
        },
        &tomb_batch,
    )?;
    assert_eq!(r2.tombstones_inserted, 1);
    assert!(gdb_b
        .get_party_pii_envelope(&TENANT_ID, &PARTY_1)?
        .is_none());
    assert!(ram_b.is_empty());

    // Subsequent UPSERT for erased PARTY_1 must fail with PartyRefErased (anti-resurrection).
    let (resurrect_cbor, _) = keys.sign_envelope(
        PARTY_1,
        32,
        NOW_US + 1_000,
        PiiBody::Upsert {
            display_name: "Hidup Lagi".to_owned(),
            contact_phone: None,
        },
    )?;
    let res_err = apply_lan_pii_batch(
        &mut gdb_b,
        &mut session_b,
        &mut ram_b,
        &apply_live,
        &LanPiiSyncBatch {
            active_frames: vec![frame_envelope(&resurrect_cbor).map_err(|e| format!("{e}"))?],
            tombstones: Vec::new(),
            verify_keys: Vec::new(),
        },
    );
    assert_eq!(
        res_err,
        Err(LanPiiError::Store(PiiStoreError::Rejected(
            PiiRejectCode::PartyRefErased
        )))
    );

    // Raw PII_ERASE in LAN active_frames must be rejected with EraseMustBeOnline.
    let (erase_cbor, _) = keys.sign_envelope(PARTY_2, 33, NOW_US, PiiBody::Erase)?;
    let erase_err = apply_lan_pii_batch(
        &mut gdb_b,
        &mut session_b,
        &mut ram_b,
        &apply_live,
        &LanPiiSyncBatch {
            active_frames: vec![frame_envelope(&erase_cbor).map_err(|e| format!("{e}"))?],
            tombstones: Vec::new(),
            verify_keys: Vec::new(),
        },
    );
    assert_eq!(
        erase_err,
        Err(LanPiiError::Reject(PiiRejectCode::EraseMustBeOnline))
    );

    // Conflicting verify key for KEY_1 must fail closed with VerifyKeyConflict.
    let conflict_err = apply_lan_pii_batch(
        &mut gdb_b,
        &mut session_b,
        &mut ram_b,
        &apply_live,
        &LanPiiSyncBatch {
            active_frames: Vec::new(),
            tombstones: Vec::new(),
            verify_keys: vec![PiiServerKey {
                key_id: KEY_1,
                ed25519_pub: s2_pub,
                state: ServerKeyState::Active,
            }],
        },
    );
    assert_eq!(
        conflict_err,
        Err(LanPiiError::Store(PiiStoreError::VerifyKeyConflict))
    );
    Ok(())
}
