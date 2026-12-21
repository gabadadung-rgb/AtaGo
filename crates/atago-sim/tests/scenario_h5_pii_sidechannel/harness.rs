//! Shared deterministic harness for `scenario_h5_pii_sidechannel`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use atago_client_engine::pii_sync::{PiiSyncError, PiiSyncTransport};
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
    encode_envelope, encode_tombstone, envelope_hash, envelope_preimage, tombstone_preimage,
    PiiActor, PiiBody, PiiCert, PiiChannel, PiiDevice, PiiEnvelope, PiiServerKey, PiiTombstone,
    PiiTrust,
};
use atago_core::pin_attempt_store::{PinAttemptStore, StoredPinState};
use atago_core::ports::{DeviceSecretPort, EntropyPort};
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareMldsa65DeviceSigner};
use atago_core::vault_blob::{seal_vault, VaultContext};
use atago_core::vault_gate::SubmitPinOutcome;
use atago_core::vault_unlock::VaultSession;
use atago_vault_sql::guarded::GuardedDb;
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

pub type SimResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
pub type SimGuardedDb = GuardedDb<SoftwareEd25519ActorSigner, SoftwareMldsa65DeviceSigner>;

pub const DEK_MAIN: [u8; VAULT_DEK_LEN] = [0x44; VAULT_DEK_LEN];
pub const TEST_PIN: &[u8] = b"246810";
pub const TENANT_ID: [u8; UUID_LEN] = [0x11; UUID_LEN];
pub const DEVICE_A: [u8; UUID_LEN] = [0x21; UUID_LEN];
pub const DEVICE_B: [u8; UUID_LEN] = [0x22; UUID_LEN];
pub const OWNER_ID: [u8; UUID_LEN] = [0x31; UUID_LEN];
pub const CASHIER_ID: [u8; UUID_LEN] = [0x32; UUID_LEN];
pub const PARTY_CUSTOMER: [u8; UUID_LEN] = [0x41; UUID_LEN];
pub const PARTY_SECOND: [u8; UUID_LEN] = [0x42; UUID_LEN];
pub const SERVER_KEY_1: [u8; UUID_LEN] = [0x51; UUID_LEN];
pub const SERVER_KEY_2: [u8; UUID_LEN] = [0x52; UUID_LEN];
pub const BASE_NOW_US: i64 = 1_765_000_000_000_000;
pub const SENTINEL_NAME: &str = "Warung Contoh";
pub const SENTINEL_PHONE: &str = "0800-0000-0000";

pub struct TempDb(pub PathBuf);

impl TempDb {
    pub fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("atago_h5sim_{tag}_{}_{n}.db", std::process::id()));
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

pub struct MemStore(pub StoredPinState);
impl PinAttemptStore for MemStore {
    fn load(&self) -> Result<StoredPinState, DomainError> {
        Ok(self.0)
    }
    fn persist(&mut self, failures: u8) -> Result<(), DomainError> {
        self.0 = StoredPinState::Provisioned { failures };
        Ok(())
    }
}

pub struct TestSecret;
impl DeviceSecretPort for TestSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new([0x5A; KDF_SECRET_LEN]))
    }
}

pub struct TestEntropy(pub u8);
impl EntropyPort for TestEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        for b in out.iter_mut() {
            self.0 = self.0.wrapping_add(7);
            *b = self.0;
        }
        Ok(())
    }
}

pub fn mono_t(secs: u64) -> MonotonicMicros {
    MonotonicMicros(MICROS_PER_SEC + secs)
}

pub fn open_guarded(
    path: &Path,
    device_bytes: [u8; UUID_LEN],
    actor_bytes: [u8; UUID_LEN],
    seed_byte: u8,
) -> SimResult<(VaultSession<MemStore>, SimGuardedDb)> {
    let ctx = VaultContext {
        device_id: &device_bytes,
        tenant_id: &TENANT_ID,
    };
    let params = KdfParams::new(KDF_MIN_M_COST_KIB, KDF_MIN_T_COST, KDF_MIN_P_COST)?;
    let blob = seal_vault(
        &DEK_MAIN,
        TEST_PIN,
        &ctx,
        params,
        &TestSecret,
        &mut TestEntropy(seed_byte),
    )?;
    let mut session = VaultSession::open(
        MemStore(StoredPinState::NotProvisioned),
        IDLE_LOCK_TIMEOUT_SECS,
    )?;
    let outcome =
        session.unlock_with_pin(blob.as_bytes(), TEST_PIN, &ctx, &TestSecret, mono_t(0))?;
    assert_eq!(outcome, SubmitPinOutcome::Unlocked);
    let device_id = DeviceId::from_bytes(device_bytes);
    let actor = SoftwareEd25519ActorSigner::new(
        ActorId::from_bytes(actor_bytes),
        Zeroizing::new([seed_byte; ED25519_SEED_LEN]),
    );
    let mldsa = SoftwareMldsa65DeviceSigner::new(
        device_id,
        Zeroizing::new([seed_byte.wrapping_add(1); MLDSA65_SEED_LEN]),
    )?;
    let gdb = GuardedDb::open(path, &mut session, device_id, actor, mldsa, mono_t(0))?;
    Ok((session, gdb))
}

pub struct SimKeys {
    pub device_a: SigningKey,
    pub device_b: SigningKey,
    pub owner: SigningKey,
    pub cashier: SigningKey,
    pub server_k1: SigningKey,
    pub server_k2: SigningKey,
    pub owner_cert_cbor: Vec<u8>,
    pub owner_cert_sig: [u8; ED25519_SIG_LEN],
    pub cashier_cert_cbor: Vec<u8>,
    pub cashier_cert_sig: [u8; ED25519_SIG_LEN],
}

impl SimKeys {
    pub fn from_seed(seed: u64) -> SimResult<Self> {
        let s = u8::try_from(seed & 0x3F).unwrap_or(1);
        let device_a = SigningKey::from_bytes(&[0xA1u8.wrapping_add(s); 32]);
        let device_b = SigningKey::from_bytes(&[0xA2u8.wrapping_add(s); 32]);
        let owner = SigningKey::from_bytes(&[0xA3u8.wrapping_add(s); 32]);
        let cashier = SigningKey::from_bytes(&[0xA4u8.wrapping_add(s); 32]);
        let server_k1 = SigningKey::from_bytes(&[0xA5u8.wrapping_add(s); 32]);
        let server_k2 = SigningKey::from_bytes(&[0xA6u8.wrapping_add(s); 32]);
        let (owner_cert_cbor, owner_cert_sig) =
            sign_cert(&owner, &OWNER_ID, &[PII_UPSERT_ACTION, PII_ERASE_ACTION])?;
        let (cashier_cert_cbor, cashier_cert_sig) =
            sign_cert(&owner, &CASHIER_ID, &[PII_UPSERT_ACTION])?;
        Ok(Self {
            device_a,
            device_b,
            owner,
            cashier,
            server_k1,
            server_k2,
            owner_cert_cbor,
            owner_cert_sig,
            cashier_cert_cbor,
            cashier_cert_sig,
        })
    }

    pub fn sign_upsert(
        &self,
        device_id: [u8; UUID_LEN],
        actor_id: [u8; UUID_LEN],
        party_ref: [u8; UUID_LEN],
        nonce: u8,
        occurred_at: i64,
        contact: (&str, Option<&str>),
    ) -> SimResult<(Vec<u8>, [u8; 32])> {
        let body = PiiBody::Upsert {
            display_name: contact.0.to_owned(),
            contact_phone: contact.1.map(str::to_owned),
        };
        self.sign_env(device_id, actor_id, party_ref, nonce, occurred_at, body)
    }

    pub fn sign_env(
        &self,
        device_id: [u8; UUID_LEN],
        actor_id: [u8; UUID_LEN],
        party_ref: [u8; UUID_LEN],
        nonce: u8,
        occurred_at: i64,
        body: PiiBody,
    ) -> SimResult<(Vec<u8>, [u8; 32])> {
        let mut env = PiiEnvelope {
            tenant_id: TENANT_ID,
            device_id,
            actor_id,
            party_ref,
            nonce_128: [nonce; 16],
            occurred_at,
            body,
            sig_device: [0u8; ED25519_SIG_LEN],
            sig_actor: [0u8; ED25519_SIG_LEN],
        };
        let dev_key = if device_id == DEVICE_A {
            &self.device_a
        } else {
            &self.device_b
        };
        let act_key = if actor_id == OWNER_ID {
            &self.owner
        } else {
            &self.cashier
        };
        let pre = envelope_preimage(&env).map_err(|e| format!("{e}"))?;
        env.sig_device = dev_key.sign(&pre).to_bytes();
        env.sig_actor = act_key.sign(&pre).to_bytes();
        let cbor = encode_envelope(&env).map_err(|e| format!("{e}"))?;
        Ok((cbor, envelope_hash(&pre)))
    }

    pub fn sign_tombstone(
        &self,
        party_ref: [u8; UUID_LEN],
        nonce: u8,
        erased_at: i64,
        server_key_id: [u8; UUID_LEN],
        server_key: &SigningKey,
    ) -> SimResult<Vec<u8>> {
        let (erase_cbor, erase_hash) = self.sign_env(
            DEVICE_A,
            OWNER_ID,
            party_ref,
            nonce,
            erased_at,
            PiiBody::Erase,
        )?;
        let mut tomb = PiiTombstone {
            tenant_id: TENANT_ID,
            party_ref,
            erase_envelope_hash: erase_hash,
            erased_at,
            server_key_id,
            erase_envelope_cbor: erase_cbor,
            sig_server: [0u8; ED25519_SIG_LEN],
        };
        tomb.sig_server = server_key.sign(&tombstone_preimage(&tomb)).to_bytes();
        encode_tombstone(&tomb).map_err(|e| format!("{e}").into())
    }
}

fn sign_cert(
    owner_key: &SigningKey,
    actor_id: &[u8; UUID_LEN],
    actions: &[&str],
) -> SimResult<(Vec<u8>, [u8; ED25519_SIG_LEN])> {
    let cert_cbor = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&TENANT_ID)),
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id)),
        (KEY_ACTIONS, CborValue::TextList(actions.to_vec())),
        (KEY_NOT_BEFORE, CborValue::Uint(1)),
        (KEY_NOT_AFTER, CborValue::Uint(2_000_000_000_000_000)),
    ]))?;
    let mut pre = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_cbor.len());
    pre.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    pre.extend_from_slice(&cert_cbor);
    Ok((cert_cbor, owner_key.sign(&pre).to_bytes()))
}

pub struct TrustBundles<'a> {
    pub devices: Vec<PiiDevice>,
    pub actors: Vec<PiiActor>,
    pub certs: Vec<PiiCert<'a>>,
    pub owner_pubs: Vec<[u8; ED25519_PUBKEY_LEN]>,
    pub server_keys: Vec<PiiServerKey>,
}

impl<'a> TrustBundles<'a> {
    pub fn build(
        keys: &'a SimKeys,
        owner_pk: [u8; ED25519_PUBKEY_LEN],
        keys_list: Vec<PiiServerKey>,
    ) -> Self {
        let devices = vec![
            PiiDevice {
                device_id: DEVICE_A,
                ed25519_pub: keys.device_a.verifying_key().to_bytes(),
                active: true,
            },
            PiiDevice {
                device_id: DEVICE_B,
                ed25519_pub: keys.device_b.verifying_key().to_bytes(),
                active: true,
            },
        ];
        let actors = vec![
            PiiActor {
                actor_id: OWNER_ID,
                ed25519_pub: keys.owner.verifying_key().to_bytes(),
                is_owner: true,
                active: true,
            },
            PiiActor {
                actor_id: CASHIER_ID,
                ed25519_pub: keys.cashier.verifying_key().to_bytes(),
                is_owner: false,
                active: true,
            },
        ];
        let certs = vec![
            PiiCert {
                subject_actor_id: OWNER_ID,
                cert_cbor: &keys.owner_cert_cbor,
                owner_sig: &keys.owner_cert_sig,
                revoked: false,
            },
            PiiCert {
                subject_actor_id: CASHIER_ID,
                cert_cbor: &keys.cashier_cert_cbor,
                owner_sig: &keys.cashier_cert_sig,
                revoked: false,
            },
        ];
        Self {
            devices,
            actors,
            certs,
            owner_pubs: vec![owner_pk],
            server_keys: keys_list,
        }
    }

    pub fn as_trust(&self, channel: PiiChannel) -> PiiTrust<'_> {
        PiiTrust {
            channel,
            tenant_id: TENANT_ID,
            devices: &self.devices,
            actors: &self.actors,
            certs: &self.certs,
            owner_pubs: &self.owner_pubs,
            server_keys: &self.server_keys,
        }
    }
}

pub fn frame_cbor(cbor: &[u8]) -> SimResult<Vec<u8>> {
    atago_core::pii_envelope::frame_envelope(cbor).map_err(|e| format!("{e}").into())
}

pub struct MockTransport {
    pub responses: Vec<Result<Vec<u8>, PiiSyncError>>,
    pub requests: Vec<Vec<u8>>,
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

pub fn server_key_cbor<'a>(
    id: &'a [u8; UUID_LEN],
    pub_key: &'a [u8; ED25519_PUBKEY_LEN],
    state: &'a str,
) -> Vec<(&'a str, CborValue<'a>)> {
    vec![
        ("key_id", CborValue::Bytes(id)),
        ("ed25519_pub", CborValue::Bytes(pub_key)),
        ("state", CborValue::Text(state)),
    ]
}
