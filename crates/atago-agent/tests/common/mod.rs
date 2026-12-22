#![allow(dead_code, clippy::too_many_arguments)]

use std::path::Path;
use std::sync::Arc;

use atago_agent::agent_state::{
    commit_enrollment_staging, encode_hex, EnrolledAgentMetadata, EnrollmentStagingBundle,
    CASHIER_PROFILE_FILE, DEVICE_CERT_CBOR_FILE, DEVICE_CERT_SIG_FILE,
    ENROLLMENT_COMMIT_MARKER_FILE, ENROLLMENT_METADATA_FILE, MLDSA_SEED_BLOB_FILE,
    PIN_STATE_V2_FILE, VAULT_KEYRING_V2_FILE, VAULT_META_FILE,
};
use atago_client_engine::{
    ClientEngineHandle, EnrollCashierV2Request, EnrollOwnerV2Request, Intent, OsMonotonicClock,
    UnlockVaultV2Request, VaultV2SpawnOptions,
};
use atago_core::argon2id::KdfParams;
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_SIG_LEN, KEY_ACTIONS, KEY_ACTOR_ID,
    KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID, MLDSA65_SEED_LEN, UUID_LEN,
    VAULT_DEK_LEN,
};
use atago_core::ids::{ActorId, DeviceId};
use atago_core::mldsa_blob::seal_mldsa_seed;
use atago_core::signer::SoftwareEd25519ActorSigner;
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_v2::pin_policy::RequestedPinPolicy;
use atago_core::vault_v2::types::ActorId as V2ActorId;
use atago_vault_platform::OsEntropy;
use zeroize::Zeroizing;

pub const TEST_CASHIER_PIN: &[u8] = b"246810";
pub const TEST_OWNER_PIN: &[u8] = b"135790";

pub fn fast_test_kdf() -> KdfParams {
    KdfParams::new(8, 1, 1).unwrap_or_else(|_| KdfParams::software_tier())
}

pub fn now_unix_us() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_micros()).ok())
        .unwrap_or(1_760_000_000_000_000)
}

pub fn sign_capability_cert(
    owner_seed: &[u8; 32],
    tenant_id: &[u8; UUID_LEN],
    actor_id: &[u8; UUID_LEN],
    actions: &[&str],
    not_before_us: i64,
    not_after_us: i64,
) -> Result<(Vec<u8>, [u8; ED25519_SIG_LEN], CertValidityWindow), String> {
    let cert_cbor = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(tenant_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(actor_id)),
        (KEY_ACTIONS, CborValue::TextList(actions.to_vec())),
        (KEY_NOT_BEFORE, CborValue::Uint(not_before_us.max(0) as u64)),
        (KEY_NOT_AFTER, CborValue::Uint(not_after_us.max(0) as u64)),
    ]))
    .map_err(|e| format!("encode cert: {e}"))?;
    use ed25519_dalek::Signer;
    let msg = [CAP_CERT_SIGNATURE_PREFIX, cert_cbor.as_slice()].concat();
    let sig = ed25519_dalek::SigningKey::from_bytes(owner_seed)
        .sign(&msg)
        .to_bytes();
    let window =
        CertValidityWindow::new(not_before_us, not_after_us).map_err(|e| format!("window: {e}"))?;
    Ok((cert_cbor, sig, window))
}

pub fn owner_pubkey_from_seed(seed: [u8; 32]) -> [u8; 32] {
    let signer =
        SoftwareEd25519ActorSigner::new(ActorId::from_bytes([0x01; 16]), Zeroizing::new(seed));
    signer.public_key_bytes()
}

pub fn test_v2_options() -> VaultV2SpawnOptions {
    VaultV2SpawnOptions {
        monotonic_clock: Some(Arc::new(OsMonotonicClock)),
        expected_kdf: Some(fast_test_kdf()),
        policy: None,
        presealed_mldsa_blob: None,
    }
}

pub fn write_enrollment_marker_artifacts(
    state_dir: &Path,
    tenant_id: [u8; UUID_LEN],
    device_id: DeviceId,
    store_name: &str,
    default_actor_id: [u8; UUID_LEN],
    supervisor_actor_ids: Vec<[u8; UUID_LEN]>,
    owner_seed: &[u8; 32],
    cert_window: CertValidityWindow,
) -> Result<(), String> {
    let owner_pub = owner_pubkey_from_seed(*owner_seed);
    let (cert_cbor, cert_sig, _) = sign_capability_cert(
        owner_seed,
        &tenant_id,
        &default_actor_id,
        &["sale", "catalog", "catalog_item_upsert"],
        cert_window.not_before_micros(),
        cert_window.not_after_micros(),
    )?;
    let mut entropy = OsEntropy::new();
    let blob = seal_mldsa_seed(
        &[0x55; MLDSA65_SEED_LEN],
        &[0xAA; VAULT_DEK_LEN],
        &device_id,
        &mut entropy,
    )
    .map_err(|e| format!("seal mldsa: {e}"))?;

    let meta = EnrolledAgentMetadata {
        tenant_id,
        device_id: *device_id.as_bytes(),
        store_name: store_name.to_owned(),
        default_actor_id,
        supervisor_actor_ids,
        tier_policy: VaultTierPolicy::Standard,
        owner_pub_hex: encode_hex(&owner_pub),
        display_name: "Kasir Uji".to_owned(),
        role_label: "Kasir".to_owned(),
    };
    let meta_json = atago_agent::agent_state::encode_enrollment_metadata(&meta);
    let profile_json = atago_agent::agent_state::encode_cashier_profile(&meta);

    // Ensure keyring/meta/pin files already exist (written by EnrollOwnerV2 + EnrollCashierV2).
    if !state_dir.join(VAULT_META_FILE).exists()
        || !state_dir.join(VAULT_KEYRING_V2_FILE).exists()
        || !state_dir.join(PIN_STATE_V2_FILE).exists()
    {
        return Err("missing vault_v2 files before committing enrollment marker".to_owned());
    }
    if !state_dir.join(MLDSA_SEED_BLOB_FILE).exists() {
        std::fs::write(state_dir.join(MLDSA_SEED_BLOB_FILE), blob.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    std::fs::write(state_dir.join(ENROLLMENT_METADATA_FILE), meta_json)
        .map_err(|e| e.to_string())?;
    std::fs::write(state_dir.join(CASHIER_PROFILE_FILE), profile_json)
        .map_err(|e| e.to_string())?;
    std::fs::write(state_dir.join(DEVICE_CERT_CBOR_FILE), cert_cbor).map_err(|e| e.to_string())?;
    std::fs::write(state_dir.join(DEVICE_CERT_SIG_FILE), cert_sig).map_err(|e| e.to_string())?;
    std::fs::write(
        state_dir.join(ENROLLMENT_COMMIT_MARKER_FILE),
        b"COMMITTED_V2",
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub async fn enroll_owner_and_cashier_v2(
    engine: &ClientEngineHandle,
    state_dir: &Path,
    tenant_id: [u8; UUID_LEN],
    device_id: DeviceId,
    store_name: &str,
    owner_actor_id: [u8; UUID_LEN],
    owner_seed: [u8; 32],
    cashier_actor_id: [u8; UUID_LEN],
    cashier_seed: [u8; 32],
) -> Result<CertValidityWindow, String> {
    let kdf = fast_test_kdf();
    engine
        .dispatch(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
            owner_actor_id: V2ActorId(owner_actor_id),
            owner_pin: Zeroizing::new(TEST_OWNER_PIN.to_vec()),
            owner_ed25519_seed: Zeroizing::new(owner_seed),
            kdf_params: kdf,
            tier_policy: VaultTierPolicy::Standard,
            requested_policy: RequestedPinPolicy::BackoffOnly,
        }))
        .await
        .map_err(|e| format!("enroll owner v2: {e}"))?;

    let now_us = now_unix_us();
    let window = CertValidityWindow::new(
        now_us.saturating_sub(3_600_000_000),
        now_us.saturating_add(86_400_000_000),
    )
    .map_err(|e| format!("window: {e}"))?;

    // Briefly unlock as Cashier? First unlock owner V2? Actually EnrollCashierV2 requires active dek_main in key_page.
    // Unlock with owner credentials via UnlockVaultV2 (cashier-mode bundle check uses slot role!).
    // Wait: owner slot has OWNER_BUNDLE_PLAINTEXT_LEN, so unlock owner first via dummy or let's enroll cashier after UnlockOwnerVaultV2?
    // Even simpler: tests that need cashier slot can call EnrollCashierV2 while owner session is unlocked!
    let (owner_cert_cbor, owner_cert_sig, _) = sign_capability_cert(
        &owner_seed,
        &tenant_id,
        &owner_actor_id,
        &[
            atago_client_engine::OWNER_HPP_CAPABILITY_ACTION,
            "approve",
            "sale",
        ],
        window.not_before_micros(),
        window.not_after_micros(),
    )?;
    let owner_proof = atago_client_engine::OwnerSessionProof::DirectOwnerKey {
        cert_cbor: owner_cert_cbor,
        owner_sig_ed25519: owner_cert_sig,
        required_action: atago_client_engine::OWNER_HPP_CAPABILITY_ACTION.to_owned(),
    };
    engine
        .dispatch(Intent::UnlockOwnerVaultV2(
            atago_client_engine::UnlockOwnerVaultV2Request {
                actor_id: V2ActorId(owner_actor_id),
                pin: Zeroizing::new(TEST_OWNER_PIN.to_vec()),
                cert_validity: window,
                proof: owner_proof,
            },
        ))
        .await
        .map_err(|e| format!("unlock owner for cashier enroll: {e}"))?;

    engine
        .dispatch(Intent::EnrollCashierV2(EnrollCashierV2Request {
            cashier_actor_id: V2ActorId(cashier_actor_id),
            cashier_pin: Zeroizing::new(TEST_CASHIER_PIN.to_vec()),
            cashier_ed25519_seed: Zeroizing::new(cashier_seed),
            kdf_params: kdf,
        }))
        .await
        .map_err(|e| format!("enroll cashier v2: {e}"))?;

    engine
        .dispatch(Intent::LockShiftChange)
        .await
        .map_err(|e| format!("lock after enroll: {e}"))?;

    // Clean up test-setup-only owner DB artifacts so agent Zero-HPP boundary tests start clean.
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(state_dir.join(format!("owner_vault.db{suffix}")));
    }

    write_enrollment_marker_artifacts(
        state_dir,
        tenant_id,
        device_id,
        store_name,
        cashier_actor_id,
        vec![owner_actor_id],
        &owner_seed,
        window,
    )?;
    Ok(window)
}

pub async fn unlock_cashier_v2_direct(
    engine: &ClientEngineHandle,
    cashier_actor_id: [u8; UUID_LEN],
    window: CertValidityWindow,
) -> Result<(), String> {
    engine
        .dispatch(Intent::UnlockVaultV2(UnlockVaultV2Request {
            actor_id: V2ActorId(cashier_actor_id),
            pin: Zeroizing::new(TEST_CASHIER_PIN.to_vec()),
            cert_validity: window,
        }))
        .await
        .map(|_| ())
        .map_err(|e| format!("unlock cashier v2: {e}"))
}

pub fn stage_bundle_for_test(
    state_dir: &Path,
    meta: EnrolledAgentMetadata,
    owner_seed: &[u8; 32],
    window: CertValidityWindow,
) -> Result<(), atago_agent::AgentError> {
    let (cert_cbor, cert_sig, _) = sign_capability_cert(
        owner_seed,
        &meta.tenant_id,
        &meta.default_actor_id,
        &["sale"],
        window.not_before_micros(),
        window.not_after_micros(),
    )
    .map_err(|_| atago_agent::AgentError::AgentStateCorruptOrIncomplete)?;
    let mut entropy = OsEntropy::new();
    let blob = seal_mldsa_seed(
        &[0x44; MLDSA65_SEED_LEN],
        &[0x77; VAULT_DEK_LEN],
        &DeviceId::from_bytes(meta.device_id),
        &mut entropy,
    )
    .map_err(|_| atago_agent::AgentError::AgentStateCorruptOrIncomplete)?;
    let bundle = EnrollmentStagingBundle {
        vault_meta_bytes: vec![1u8; 32],
        vault_keyring_v2_bytes: vec![2u8; 64],
        pin_state_v2_bytes: vec![3u8; 32],
        mldsa_seed_blob: blob,
        device_cert_cbor: cert_cbor,
        device_cert_sig: cert_sig,
        metadata: meta,
    };
    commit_enrollment_staging(state_dir, &bundle)
}
