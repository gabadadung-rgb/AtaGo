//! Crash-safe atomic staging and AEAD-sealed pending join enrollment persistence (`ADR-0182`).
//!
//! Device/actor seeds in `pending_join.bin` are ALWAYS sealed under `XChaCha20-Poly1305`
//! with a key derived from `device_bound_secret` — never stored as plaintext on disk.

use std::fmt;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{
    ED25519_PUBKEY_LEN, ED25519_SEED_LEN, ED25519_SIG_LEN, KDF_SECRET_LEN, MLDSA65_SEED_LEN,
    MLDSA_BLOB_LEN, UUID_LEN, VAULT_DEK_LEN,
};
use atago_core::mldsa_blob::MldsaSeedBlob;
use atago_core::ports::EntropyPort;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use super::{
    DEVICE_CERT_CBOR_FILE, DEVICE_CERT_SIG_FILE, DEVICE_ED25519_BLOB_FILE,
    DOMAIN_DEVICE_ED25519_BLOB_KEY, DOMAIN_PENDING_JOIN_AEAD_KEY, ENROLLMENT_COMMIT_MARKER_FILE,
    MLDSA_SEED_BLOB_FILE, PENDING_JOIN_FILE, PIN_STATE_V2_FILE, STAGING_DIR_NAME,
    VAULT_KEYRING_V2_FILE, VAULT_META_FILE, VAULT_RECOVERY_BIN_FILE, WIRE_SCHEMA_V1,
};
use crate::error::ClientEngineError;

const NONCE_LEN: usize = 24;
const COMMIT_MARKER_BYTES: &[u8] = b"COMMITTED_V2";

const KEY_SCHEMA: &str = "schema";
const KEY_REQUEST_ID: &str = "request_id";
const KEY_TENANT_ID: &str = "tenant_id";
const KEY_DEVICE_ID: &str = "device_id";
const KEY_ACTOR_ID: &str = "actor_id";
const KEY_DISPLAY_NAME: &str = "display_name";
const KEY_EXPIRES_AT_US: &str = "expires_at_us";
const KEY_DEVICE_ED_SEED: &str = "device_ed_seed";
const KEY_DEVICE_MLDSA_SEED: &str = "device_mldsa_seed";
const KEY_ACTOR_ED_SEED: &str = "actor_ed_seed";
const KEY_OWNER_ED_PUB: &str = "owner_ed_pub";

/// High-level local onboarding state on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnboardingEnrollmentState {
    Unenrolled,
    PendingJoin,
    Enrolled,
    CorruptOrIncomplete,
}

/// Sensitive pending enrollment state persisted sealed between app restarts.
#[derive(Clone, PartialEq, Eq)]
pub struct PendingJoinEnvelope {
    pub request_id: [u8; UUID_LEN],
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub actor_id: [u8; UUID_LEN],
    pub owner_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub display_name: String,
    pub expires_at_us: i64,
    pub device_ed25519_seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    pub device_mldsa65_seed: Zeroizing<[u8; MLDSA65_SEED_LEN]>,
    pub actor_ed25519_seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
}

impl fmt::Debug for PendingJoinEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingJoinEnvelope")
            .field("request_id", &self.request_id)
            .field("tenant_id", &self.tenant_id)
            .field("device_id", &self.device_id)
            .field("actor_id", &self.actor_id)
            .field("owner_ed25519_pub", &"<present>")
            .field("display_name", &self.display_name)
            .field("expires_at_us", &self.expires_at_us)
            .field("device_ed25519_seed", &"<redacted>")
            .field("device_mldsa65_seed", &"<redacted>")
            .field("actor_ed25519_seed", &"<redacted>")
            .finish()
    }
}

/// Complete set of staged artifacts written atomically during finalization.
pub struct EnrolledStagingBundle {
    pub vault_meta_bytes: Vec<u8>,
    pub vault_keyring_v2_bytes: Vec<u8>,
    pub pin_state_v2_bytes: Vec<u8>,
    pub mldsa_seed_blob: MldsaSeedBlob,
    pub device_ed25519_blob_bytes: Option<Vec<u8>>,
    pub recovery_bin_bytes: Option<Vec<u8>>,
    pub device_cert_cbor: Vec<u8>,
    pub device_cert_sig: [u8; ED25519_SIG_LEN],
}

/// Inspects `vault_dir` strictly using `enrollment_commit.marker` and `pending_join.bin`.
pub fn is_enrolled_on_disk(vault_dir: &Path) -> OnboardingEnrollmentState {
    let marker = vault_dir.join(ENROLLMENT_COMMIT_MARKER_FILE);
    if marker.exists() {
        return match verify_committed_artifacts(vault_dir) {
            Ok(()) => OnboardingEnrollmentState::Enrolled,
            Err(()) => OnboardingEnrollmentState::CorruptOrIncomplete,
        };
    }
    let staging = vault_dir.join(STAGING_DIR_NAME);
    if staging.exists() {
        let _ = fs::remove_dir_all(&staging);
    }
    if vault_dir.join(PENDING_JOIN_FILE).exists() {
        return OnboardingEnrollmentState::PendingJoin;
    }
    OnboardingEnrollmentState::Unenrolled
}

/// Seals and atomically persists `PendingJoinEnvelope` under `device_bound_secret`.
pub fn save_pending_join_sealed(
    vault_dir: &Path,
    device_secret: &[u8; KDF_SECRET_LEN],
    envelope: &PendingJoinEnvelope,
) -> Result<(), ClientEngineError> {
    fs::create_dir_all(vault_dir).map_err(|_| staging_io_err())?;
    let plain = Zeroizing::new(encode_pending_envelope(envelope)?);
    let key = derive_pending_aead_key(device_secret);
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let mut nonce_bytes = [0u8; NONCE_LEN];
    openssl::rand::rand_bytes(&mut nonce_bytes).map_err(|_| staging_io_err())?;
    let aad = build_pending_aad(&envelope.request_id, &envelope.device_id);
    let xnonce = <&XNonce>::try_from(nonce_bytes.as_slice()).map_err(|_| staging_io_err())?;
    let ct = cipher
        .encrypt(
            xnonce,
            Payload {
                msg: plain.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| staging_io_err())?;

    let mut wire = Vec::with_capacity(UUID_LEN * 2 + NONCE_LEN + ct.len());
    wire.extend_from_slice(&envelope.request_id);
    wire.extend_from_slice(&envelope.device_id);
    wire.extend_from_slice(&nonce_bytes);
    wire.extend_from_slice(&ct);

    let tmp_path = vault_dir.join("pending_join.bin.tmp");
    let final_path = vault_dir.join(PENDING_JOIN_FILE);
    write_synced(&tmp_path, &wire)?;
    fs::rename(&tmp_path, &final_path).map_err(|_| staging_io_err())?;
    sync_dir(vault_dir);
    Ok(())
}

/// Loads and decrypts `PendingJoinEnvelope` using `device_bound_secret`.
pub fn load_pending_join_sealed(
    vault_dir: &Path,
    device_secret: &[u8; KDF_SECRET_LEN],
) -> Result<Option<PendingJoinEnvelope>, ClientEngineError> {
    let path = vault_dir.join(PENDING_JOIN_FILE);
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read(&path).map_err(|_| staging_io_err())?;
    let min_len = UUID_LEN * 2 + NONCE_LEN + 16;
    if raw.len() < min_len {
        return Err(staging_corrupt_err());
    }
    let request_id: [u8; UUID_LEN] = raw
        .get(0..UUID_LEN)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(staging_corrupt_err)?;
    let device_id: [u8; UUID_LEN] = raw
        .get(UUID_LEN..UUID_LEN * 2)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(staging_corrupt_err)?;
    let nonce_bytes = raw
        .get(UUID_LEN * 2..UUID_LEN * 2 + NONCE_LEN)
        .ok_or_else(staging_corrupt_err)?;
    let ct = raw
        .get(UUID_LEN * 2 + NONCE_LEN..)
        .ok_or_else(staging_corrupt_err)?;

    let key = derive_pending_aead_key(device_secret);
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let aad = build_pending_aad(&request_id, &device_id);
    let xnonce = <&XNonce>::try_from(nonce_bytes).map_err(|_| staging_corrupt_err())?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(xnonce, Payload { msg: ct, aad: &aad })
            .map_err(|_| staging_corrupt_err())?,
    );
    Ok(Some(decode_pending_envelope(&plain)?))
}

/// Removes `pending_join.bin` if present.
pub fn clear_pending_join_file(vault_dir: &Path) -> Result<(), ClientEngineError> {
    let path = vault_dir.join(PENDING_JOIN_FILE);
    if path.exists() {
        fs::remove_file(path).map_err(|_| staging_io_err())?;
        sync_dir(vault_dir);
    }
    Ok(())
}

/// Atomically stages and commits enrolled V2 artifacts, writing `enrollment_commit.marker` last.
pub fn commit_enrolled_staging(
    vault_dir: &Path,
    bundle: &EnrolledStagingBundle,
) -> Result<(), ClientEngineError> {
    fs::create_dir_all(vault_dir).map_err(|_| staging_io_err())?;
    if matches!(
        is_enrolled_on_disk(vault_dir),
        OnboardingEnrollmentState::Enrolled
    ) {
        return Err(ClientEngineError::VaultAlreadyProvisioned);
    }
    let staging = vault_dir.join(STAGING_DIR_NAME);
    if staging.exists() {
        let _ = fs::remove_dir_all(&staging);
    }
    fs::create_dir_all(&staging).map_err(|_| staging_io_err())?;

    write_synced(&staging.join(VAULT_META_FILE), &bundle.vault_meta_bytes)?;
    write_synced(
        &staging.join(VAULT_KEYRING_V2_FILE),
        &bundle.vault_keyring_v2_bytes,
    )?;
    write_synced(&staging.join(PIN_STATE_V2_FILE), &bundle.pin_state_v2_bytes)?;
    write_synced(
        &staging.join(MLDSA_SEED_BLOB_FILE),
        bundle.mldsa_seed_blob.as_bytes(),
    )?;
    if let Some(dev_blob) = bundle.device_ed25519_blob_bytes.as_deref() {
        write_synced(&staging.join(DEVICE_ED25519_BLOB_FILE), dev_blob)?;
    }
    if let Some(rec_bin) = bundle.recovery_bin_bytes.as_deref() {
        write_synced(&staging.join(VAULT_RECOVERY_BIN_FILE), rec_bin)?;
    }
    write_synced(
        &staging.join(DEVICE_CERT_CBOR_FILE),
        &bundle.device_cert_cbor,
    )?;
    write_synced(&staging.join(DEVICE_CERT_SIG_FILE), &bundle.device_cert_sig)?;
    write_synced(
        &staging.join(ENROLLMENT_COMMIT_MARKER_FILE),
        COMMIT_MARKER_BYTES,
    )?;

    promote_file(vault_dir, &staging, VAULT_META_FILE)?;
    promote_file(vault_dir, &staging, VAULT_KEYRING_V2_FILE)?;
    promote_file(vault_dir, &staging, PIN_STATE_V2_FILE)?;
    promote_file(vault_dir, &staging, MLDSA_SEED_BLOB_FILE)?;
    if bundle.device_ed25519_blob_bytes.is_some() {
        promote_file(vault_dir, &staging, DEVICE_ED25519_BLOB_FILE)?;
    }
    if bundle.recovery_bin_bytes.is_some() {
        promote_file(vault_dir, &staging, VAULT_RECOVERY_BIN_FILE)?;
    }
    promote_file(vault_dir, &staging, DEVICE_CERT_CBOR_FILE)?;
    promote_file(vault_dir, &staging, DEVICE_CERT_SIG_FILE)?;
    promote_file(vault_dir, &staging, ENROLLMENT_COMMIT_MARKER_FILE)?;
    let _ = fs::remove_dir_all(&staging);
    Ok(())
}

/// Seals `device_ed25519_seed` under `DEK_main` using XChaCha20-Poly1305 with AAD `device_id || tenant_id`.
pub fn seal_device_ed25519_seed<E: EntropyPort>(
    seed: &[u8; ED25519_SEED_LEN],
    dek_main: &[u8; VAULT_DEK_LEN],
    device_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
    entropy: &mut E,
) -> Result<Vec<u8>, ClientEngineError> {
    let key = derive_device_ed_blob_key(dek_main);
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let mut nonce_bytes = [0u8; NONCE_LEN];
    entropy
        .fill(&mut nonce_bytes)
        .map_err(ClientEngineError::Domain)?;
    let aad = build_pending_aad(device_id, tenant_id);
    let xnonce = <&XNonce>::try_from(nonce_bytes.as_slice()).map_err(|_| staging_io_err())?;
    let ct = cipher
        .encrypt(
            xnonce,
            Payload {
                msg: seed.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| staging_io_err())?;
    let mut wire = Vec::with_capacity(NONCE_LEN + ct.len());
    wire.extend_from_slice(&nonce_bytes);
    wire.extend_from_slice(&ct);
    Ok(wire)
}

/// Opens and decrypts a sealed `device_ed25519.blob` using `DEK_main` and AAD `device_id || tenant_id`.
pub fn open_device_ed25519_seed(
    blob: &[u8],
    dek_main: &[u8; VAULT_DEK_LEN],
    device_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
) -> Result<Zeroizing<[u8; ED25519_SEED_LEN]>, ClientEngineError> {
    let expected_len = NONCE_LEN + ED25519_SEED_LEN + 16;
    if blob.len() != expected_len {
        return Err(staging_corrupt_err());
    }
    let nonce_bytes = blob.get(0..NONCE_LEN).ok_or_else(staging_corrupt_err)?;
    let ct = blob.get(NONCE_LEN..).ok_or_else(staging_corrupt_err)?;
    let key = derive_device_ed_blob_key(dek_main);
    let cipher = XChaCha20Poly1305::new((&*key).into());
    let aad = build_pending_aad(device_id, tenant_id);
    let xnonce = <&XNonce>::try_from(nonce_bytes).map_err(|_| staging_corrupt_err())?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(xnonce, Payload { msg: ct, aad: &aad })
            .map_err(|_| staging_corrupt_err())?,
    );
    let mut seed = Zeroizing::new([0u8; ED25519_SEED_LEN]);
    if plain.len() != ED25519_SEED_LEN {
        return Err(staging_corrupt_err());
    }
    seed.copy_from_slice(&plain);
    Ok(seed)
}

fn derive_device_ed_blob_key(dek_main: &[u8; VAULT_DEK_LEN]) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_DEVICE_ED25519_BLOB_KEY);
    hasher.update(dek_main);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

fn verify_committed_artifacts(vault_dir: &Path) -> Result<(), ()> {
    require_non_empty(&vault_dir.join(VAULT_META_FILE))?;
    require_non_empty(&vault_dir.join(VAULT_KEYRING_V2_FILE))?;
    require_non_empty(&vault_dir.join(PIN_STATE_V2_FILE))?;
    require_exact_len(&vault_dir.join(MLDSA_SEED_BLOB_FILE), MLDSA_BLOB_LEN)?;
    require_non_empty(&vault_dir.join(DEVICE_CERT_CBOR_FILE))?;
    require_exact_len(&vault_dir.join(DEVICE_CERT_SIG_FILE), ED25519_SIG_LEN)?;
    Ok(())
}

fn require_non_empty(path: &Path) -> Result<(), ()> {
    let len = fs::metadata(path).map_err(|_| ())?.len();
    if len == 0 {
        return Err(());
    }
    Ok(())
}

fn require_exact_len(path: &Path, expected: usize) -> Result<(), ()> {
    let len = fs::metadata(path).map_err(|_| ())?.len();
    if len != expected as u64 {
        return Err(());
    }
    Ok(())
}

fn derive_pending_aead_key(device_secret: &[u8; KDF_SECRET_LEN]) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_PENDING_JOIN_AEAD_KEY);
    hasher.update(device_secret);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

fn build_pending_aad(
    request_id: &[u8; UUID_LEN],
    device_id: &[u8; UUID_LEN],
) -> [u8; UUID_LEN * 2] {
    let mut aad = [0u8; UUID_LEN * 2];
    if let Some(dst) = aad.get_mut(0..UUID_LEN) {
        dst.copy_from_slice(request_id);
    }
    if let Some(dst) = aad.get_mut(UUID_LEN..UUID_LEN * 2) {
        dst.copy_from_slice(device_id);
    }
    aad
}

fn encode_pending_envelope(env: &PendingJoinEnvelope) -> Result<Vec<u8>, ClientEngineError> {
    let exp_u64 = u64::try_from(env.expires_at_us).map_err(|_| staging_corrupt_err())?;
    encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(WIRE_SCHEMA_V1)),
        (KEY_REQUEST_ID, CborValue::Bytes(&env.request_id)),
        (KEY_TENANT_ID, CborValue::Bytes(&env.tenant_id)),
        (KEY_DEVICE_ID, CborValue::Bytes(&env.device_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(&env.actor_id)),
        (KEY_OWNER_ED_PUB, CborValue::Bytes(&env.owner_ed25519_pub)),
        (KEY_DISPLAY_NAME, CborValue::Text(&env.display_name)),
        (KEY_EXPIRES_AT_US, CborValue::Uint(exp_u64)),
        (
            KEY_DEVICE_ED_SEED,
            CborValue::Bytes(env.device_ed25519_seed.as_slice()),
        ),
        (
            KEY_DEVICE_MLDSA_SEED,
            CborValue::Bytes(env.device_mldsa65_seed.as_slice()),
        ),
        (
            KEY_ACTOR_ED_SEED,
            CborValue::Bytes(env.actor_ed25519_seed.as_slice()),
        ),
    ]))
    .map_err(ClientEngineError::Domain)
}

fn decode_pending_envelope(bytes: &[u8]) -> Result<PendingJoinEnvelope, ClientEngineError> {
    let root = decode_deterministic(bytes).map_err(|_| staging_corrupt_err())?;
    let entries = match &root {
        CborValue::Map(items) => items.as_slice(),
        _ => return Err(staging_corrupt_err()),
    };
    let get = |k: &str| entries.iter().find(|(n, _)| *n == k).map(|(_, v)| v);
    let fixed = |k: &str, out: &mut [u8]| -> Result<(), ClientEngineError> {
        match get(k) {
            Some(CborValue::Bytes(raw)) if raw.len() == out.len() => {
                out.copy_from_slice(raw);
                Ok(())
            }
            _ => Err(staging_corrupt_err()),
        }
    };
    let mut request_id = [0u8; UUID_LEN];
    let mut tenant_id = [0u8; UUID_LEN];
    let mut device_id = [0u8; UUID_LEN];
    let mut actor_id = [0u8; UUID_LEN];
    let mut owner_ed25519_pub = [0u8; ED25519_PUBKEY_LEN];
    let mut device_ed = Zeroizing::new([0u8; ED25519_SEED_LEN]);
    let mut device_mldsa = Zeroizing::new([0u8; MLDSA65_SEED_LEN]);
    let mut actor_ed = Zeroizing::new([0u8; ED25519_SEED_LEN]);
    fixed(KEY_REQUEST_ID, &mut request_id)?;
    fixed(KEY_TENANT_ID, &mut tenant_id)?;
    fixed(KEY_DEVICE_ID, &mut device_id)?;
    fixed(KEY_ACTOR_ID, &mut actor_id)?;
    fixed(KEY_OWNER_ED_PUB, &mut owner_ed25519_pub)?;
    fixed(KEY_DEVICE_ED_SEED, device_ed.as_mut_slice())?;
    fixed(KEY_DEVICE_MLDSA_SEED, device_mldsa.as_mut_slice())?;
    fixed(KEY_ACTOR_ED_SEED, actor_ed.as_mut_slice())?;
    let display_name = match get(KEY_DISPLAY_NAME) {
        Some(CborValue::Text(s)) => (*s).to_owned(),
        _ => return Err(staging_corrupt_err()),
    };
    let expires_at_us = match get(KEY_EXPIRES_AT_US) {
        Some(CborValue::Uint(v)) => i64::try_from(*v).map_err(|_| staging_corrupt_err())?,
        _ => return Err(staging_corrupt_err()),
    };
    Ok(PendingJoinEnvelope {
        request_id,
        tenant_id,
        device_id,
        actor_id,
        owner_ed25519_pub,
        display_name,
        expires_at_us,
        device_ed25519_seed: device_ed,
        device_mldsa65_seed: device_mldsa,
        actor_ed25519_seed: actor_ed,
    })
}

fn write_synced(path: &Path, bytes: &[u8]) -> Result<(), ClientEngineError> {
    let mut file = File::create(path).map_err(|_| staging_io_err())?;
    file.write_all(bytes).map_err(|_| staging_io_err())?;
    file.sync_all().map_err(|_| staging_io_err())
}

fn promote_file(vault_dir: &Path, staging: &Path, name: &str) -> Result<(), ClientEngineError> {
    fs::rename(staging.join(name), vault_dir.join(name)).map_err(|_| staging_io_err())?;
    sync_dir(vault_dir);
    Ok(())
}

fn sync_dir(dir: &Path) {
    if let Ok(handle) = File::open(dir) {
        let _ = handle.sync_all();
    }
}

fn staging_io_err() -> ClientEngineError {
    ClientEngineError::InvalidConfig(
        "Penyimpanan sementara pendaftaran tidak dapat ditulis. Periksa ruang penyimpanan perangkat."
            .to_owned(),
    )
}

fn staging_corrupt_err() -> ClientEngineError {
    ClientEngineError::InvalidConfig(
        "Data pengaturan perangkat ini belum lengkap atau tidak terbaca. Biarkan dulu data yang ada dan minta pemilik toko mengeceknya."
            .to_owned(),
    )
}
