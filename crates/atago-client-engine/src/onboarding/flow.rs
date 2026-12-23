//! High-level `ADR-0182` onboarding cryptographic builders and crash-safe local finalizers.

use std::path::Path;

use atago_core::argon2id::KdfParams;
use atago_core::capability_check::validate_capability_cert_for_issuance;
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_PUBKEY_LEN, ED25519_SEED_LEN,
    ED25519_SIG_LEN, KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA,
    KEY_TENANT_ID, MLDSA65_PUBKEY_LEN, MLDSA65_SEED_LEN, MLDSA65_SIG_LEN, UUID_LEN, VAULT_DEK_LEN,
    VAULT_NONCE_LEN,
};
use atago_core::ids::DeviceId;
use atago_core::mldsa_blob::seal_mldsa_seed;
use atago_core::ports::{DeviceSecretPort, EntropyPort};
use atago_core::signer::{
    sign_ed25519_with_seed, SoftwareEd25519DeviceSigner, SoftwareMldsa65DeviceSigner,
};
use atago_core::vault_blob::VaultContext;
use atago_core::vault_policy::{
    DevicePasscodeStatus, ProtectionAssessment, ProtectionLevel, VaultPlatform, VaultTierPolicy,
};
use atago_core::vault_v2::aad::build_slot_aad;
use atago_core::vault_v2::consts::{CASHIER_BUNDLE_PLAINTEXT_LEN, OWNER_BUNDLE_PLAINTEXT_LEN};
use atago_core::vault_v2::kek::{open_bundle_into, seal_bundle, OpenBundleRequest};
use atago_core::vault_v2::keyring_codec::{decode_keyring, encode_keyring};
use atago_core::vault_v2::keyring_ops::enroll_owner;
use atago_core::vault_v2::pin_state_codec::encode_pin_state;
use atago_core::vault_v2::ports::KeyringV2StorePort;
use atago_core::vault_v2::recovery_ops::{register_recovery_bundle, RegisterRecoveryRequest};
use atago_core::vault_v2::types::{
    ActorId as V2ActorId, DeviceId as V2DeviceId, KeySlot, PinStateV2, RoleClass, SlotStatus,
    TenantId as V2TenantId, VaultKeyringV2,
};
use atago_core::vault_v2::vault_recovery::{RecoveryBundle, RECOVERY_SECRET_LEN};
use atago_vault_store::vault_meta::VaultProtectionMeta;
use atago_vault_store::vault_recovery_store::FileRecoveryStore;
use atago_vault_store::vault_v2_store::{FileKeyringV2Store, FilePinStateStoreV2};
use zeroize::Zeroizing;

use super::staging::{
    clear_pending_join_file, commit_enrolled_staging, seal_device_ed25519_seed,
    EnrolledStagingBundle, PendingJoinEnvelope,
};
use super::wire::{
    compute_enroll_mldsa_ctx, compute_join_secret_hash, sign_actor_pop, sign_device_mldsa_pop,
    sign_device_pop, sign_owner_pop,
};
use super::{
    ACTION_APPROVE, CERT_DEFAULT_VALIDITY_DAYS, MICROS_PER_SEC, PIN_STATE_V2_FILE, SECS_PER_DAY,
    VAULT_KEYRING_V2_FILE, VAULT_RECOVERY_BIN_FILE,
};
use crate::error::ClientEngineError;

/// Generated cryptographic proof bundle for `POST /v1/genesis/claim/commit`.
pub struct ClaimCryptoBundle {
    pub owner_key_id: [u8; UUID_LEN],
    pub owner_actor_id: [u8; UUID_LEN],
    pub owner_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub owner_ed25519_seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    pub device_id: [u8; UUID_LEN],
    pub device_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub device_ed25519_seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    pub device_mldsa65_pub: [u8; MLDSA65_PUBKEY_LEN],
    pub device_mldsa65_seed: Zeroizing<[u8; MLDSA65_SEED_LEN]>,
    pub cert_id: [u8; UUID_LEN],
    pub cert_cbor: Vec<u8>,
    pub owner_sig_ed25519: [u8; ED25519_SIG_LEN],
    pub sig_owner_pop: [u8; ED25519_SIG_LEN],
    pub sig_device_pop: [u8; ED25519_SIG_LEN],
    pub sig_device_mldsa65_pop: [u8; MLDSA65_SIG_LEN],
}

/// Generated cryptographic proof bundle for `POST /v1/enrollment/claim`.
pub struct EnrollmentCryptoBundle {
    pub request_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub device_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub device_ed25519_seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    pub device_mldsa65_pub: [u8; MLDSA65_PUBKEY_LEN],
    pub device_mldsa65_seed: Zeroizing<[u8; MLDSA65_SEED_LEN]>,
    pub actor_id: [u8; UUID_LEN],
    pub actor_ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub actor_ed25519_seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    pub sig_device_pop: [u8; ED25519_SIG_LEN],
    pub sig_device_mldsa65_pop: [u8; MLDSA65_SIG_LEN],
    pub sig_actor_pop: [u8; ED25519_SIG_LEN],
}

/// Inputs required to finalize an Owner `Claim` locally after server commit.
///
/// `DEK_main` and `DEK_owner` are always extracted directly from the `KeySlot` created by
/// `enroll_owner(...)` so keyring, `vault_recovery.bin`, `mldsa_seed.blob`, and
/// `device_ed25519.blob` share one guaranteed consistent key set.
pub struct ClaimFinalizeInput<'a> {
    pub vault_dir: &'a Path,
    pub tenant_id: [u8; UUID_LEN],
    pub owner_pin: Zeroizing<Vec<u8>>,
    pub tier: VaultTierPolicy,
    pub protection_level: ProtectionLevel,
    pub kdf_params: KdfParams,
    pub crypto: &'a ClaimCryptoBundle,
}

/// Outcome of finalizing an Owner `Claim` locally.
pub struct ClaimFinalizeOutcome {
    pub recovery_code_56: Option<Zeroizing<String>>,
}

/// Inputs required to finalize an approved Cashier `Join` locally.
pub struct JoinFinalizeInput<'a> {
    pub vault_dir: &'a Path,
    pub cashier_pin: Zeroizing<Vec<u8>>,
    pub tier: VaultTierPolicy,
    pub protection_level: ProtectionLevel,
    pub kdf_params: KdfParams,
    pub owner_ed25519_pub: &'a [u8; ED25519_PUBKEY_LEN],
    pub cert_cbor: &'a [u8],
    pub owner_sig_ed25519: &'a [u8; ED25519_SIG_LEN],
    pub pending: &'a PendingJoinEnvelope,
    pub dek_main: &'a [u8; VAULT_DEK_LEN],
}

/// Generates an RFC 9562 UUIDv7 using `now_ms` and `entropy`.
pub fn generate_uuid_v7_bytes(
    now_ms: u64,
    entropy: &mut dyn EntropyPort,
) -> Result<[u8; UUID_LEN], ClientEngineError> {
    let mut bytes = [0u8; UUID_LEN];
    entropy
        .fill(&mut bytes)
        .map_err(ClientEngineError::Domain)?;
    let ts_be = now_ms.to_be_bytes();
    if let (Some(dst), Some(src)) = (bytes.get_mut(0..6), ts_be.get(2..8)) {
        dst.copy_from_slice(src);
    }
    if let Some(ver) = bytes.get_mut(6) {
        *ver = (*ver & 0x0F) | 0x70;
    }
    if let Some(var) = bytes.get_mut(8) {
        *var = (*var & 0x3F) | 0x80;
    }
    Ok(bytes)
}

/// Generates an Ed25519 seed and its derived public key.
pub fn generate_ed25519_seed_and_pub(
    entropy: &mut dyn EntropyPort,
) -> Result<(Zeroizing<[u8; ED25519_SEED_LEN]>, [u8; ED25519_PUBKEY_LEN]), ClientEngineError> {
    let mut seed = Zeroizing::new([0u8; ED25519_SEED_LEN]);
    entropy
        .fill(seed.as_mut_slice())
        .map_err(ClientEngineError::Domain)?;
    let helper =
        SoftwareEd25519DeviceSigner::new(DeviceId::from_bytes([0u8; UUID_LEN]), seed.clone());
    let pubkey = helper.public_key_bytes();
    Ok((seed, pubkey))
}

/// Generates an ML-DSA-65 seed and its derived public key.
pub fn generate_mldsa65_seed_and_pub(
    entropy: &mut dyn EntropyPort,
) -> Result<(Zeroizing<[u8; MLDSA65_SEED_LEN]>, [u8; MLDSA65_PUBKEY_LEN]), ClientEngineError> {
    let mut seed = Zeroizing::new([0u8; MLDSA65_SEED_LEN]);
    entropy
        .fill(seed.as_mut_slice())
        .map_err(ClientEngineError::Domain)?;
    let helper =
        SoftwareMldsa65DeviceSigner::new(DeviceId::from_bytes([0u8; UUID_LEN]), seed.clone())
            .map_err(ClientEngineError::Domain)?;
    let pubkey = helper.public_key_bytes();
    Ok((seed, pubkey))
}

/// Builds 3-key PoP signatures and initial Owner capability certificate for `claim/commit`.
pub fn build_claim_commit_crypto(
    tenant_id: [u8; UUID_LEN],
    now_micros: i64,
    entropy: &mut dyn EntropyPort,
) -> Result<ClaimCryptoBundle, ClientEngineError> {
    let now_ms = u64::try_from(now_micros.max(0) / 1_000).unwrap_or(0);
    let owner_key_id = generate_uuid_v7_bytes(now_ms, entropy)?;
    let owner_actor_id = generate_uuid_v7_bytes(now_ms, entropy)?;
    let device_id = generate_uuid_v7_bytes(now_ms, entropy)?;
    let cert_id = generate_uuid_v7_bytes(now_ms, entropy)?;

    let (owner_seed, owner_pub) = generate_ed25519_seed_and_pub(entropy)?;
    let (dev_ed_seed, dev_ed_pub) = generate_ed25519_seed_and_pub(entropy)?;
    let (dev_pq_seed, dev_pq_pub) = generate_mldsa65_seed_and_pub(entropy)?;

    let not_after =
        now_micros.saturating_add(CERT_DEFAULT_VALIDITY_DAYS * SECS_PER_DAY * MICROS_PER_SEC);
    let cert_cbor =
        build_initial_owner_cert_cbor(tenant_id, owner_actor_id, now_micros, not_after)?;
    let owner_sig_ed25519 = sign_capability_cert(&owner_seed, &cert_cbor);
    let cert_blake3 = *blake3::hash(&cert_cbor).as_bytes();

    let sig_owner_pop = sign_owner_pop(
        &owner_seed,
        &tenant_id,
        &owner_actor_id,
        &device_id,
        &cert_blake3,
    )?;
    let sig_device_pop = sign_device_pop(
        &dev_ed_seed,
        &tenant_id,
        &device_id,
        &owner_pub,
        &cert_blake3,
    )?;
    let sig_device_mldsa65_pop = sign_device_mldsa_pop(
        &dev_pq_seed,
        &tenant_id,
        &device_id,
        &dev_ed_pub,
        &cert_blake3,
        entropy,
    )?;

    Ok(ClaimCryptoBundle {
        owner_key_id,
        owner_actor_id,
        owner_ed25519_pub: owner_pub,
        owner_ed25519_seed: owner_seed,
        device_id,
        device_ed25519_pub: dev_ed_pub,
        device_ed25519_seed: dev_ed_seed,
        device_mldsa65_pub: dev_pq_pub,
        device_mldsa65_seed: dev_pq_seed,
        cert_id,
        cert_cbor,
        owner_sig_ed25519,
        sig_owner_pop,
        sig_device_pop,
        sig_device_mldsa65_pop,
    })
}

/// Builds 3-key PoP signatures for `POST /v1/enrollment/claim`.
pub fn build_enrollment_claim_crypto(
    join_code_12: &str,
    tenant_id: [u8; UUID_LEN],
    owner_ed25519_pub: &[u8; ED25519_PUBKEY_LEN],
    now_micros: i64,
    entropy: &mut dyn EntropyPort,
) -> Result<EnrollmentCryptoBundle, ClientEngineError> {
    let now_ms = u64::try_from(now_micros.max(0) / 1_000).unwrap_or(0);
    let request_id = generate_uuid_v7_bytes(now_ms, entropy)?;
    let device_id = generate_uuid_v7_bytes(now_ms, entropy)?;
    let actor_id = generate_uuid_v7_bytes(now_ms, entropy)?;

    let (dev_ed_seed, dev_ed_pub) = generate_ed25519_seed_and_pub(entropy)?;
    let (dev_pq_seed, dev_pq_pub) = generate_mldsa65_seed_and_pub(entropy)?;
    let (act_ed_seed, act_ed_pub) = generate_ed25519_seed_and_pub(entropy)?;

    let join_secret_hash = compute_join_secret_hash(join_code_12);
    let ctx_blake3 = compute_enroll_mldsa_ctx(&join_secret_hash, &actor_id, &act_ed_pub);

    let sig_device_pop = sign_device_pop(
        &dev_ed_seed,
        &tenant_id,
        &device_id,
        owner_ed25519_pub,
        &ctx_blake3,
    )?;
    let sig_device_mldsa65_pop = sign_device_mldsa_pop(
        &dev_pq_seed,
        &tenant_id,
        &device_id,
        &dev_ed_pub,
        &ctx_blake3,
        entropy,
    )?;
    let sig_actor_pop = sign_actor_pop(&act_ed_seed, &join_secret_hash, &device_id, &actor_id)?;

    Ok(EnrollmentCryptoBundle {
        request_id,
        device_id,
        device_ed25519_pub: dev_ed_pub,
        device_ed25519_seed: dev_ed_seed,
        device_mldsa65_pub: dev_pq_pub,
        device_mldsa65_seed: dev_pq_seed,
        actor_id,
        actor_ed25519_pub: act_ed_pub,
        actor_ed25519_seed: act_ed_seed,
        sig_device_pop,
        sig_device_mldsa65_pop,
        sig_actor_pop,
    })
}

/// Finalizes an Owner `Claim` locally via crash-safe staging (`VaultKeyringV2`, `MldsaSeedBlob`,
/// `FilePinStateStoreV2`, and `vault_recovery.bin` for non-`HighValue`).
pub fn finalize_claim_local_vault<S, E>(
    input: ClaimFinalizeInput<'_>,
    secret_port: &S,
    entropy: &mut E,
) -> Result<ClaimFinalizeOutcome, ClientEngineError>
where
    S: DeviceSecretPort,
    E: EntropyPort,
{
    let tmp_dir = input.vault_dir.join(".claim_build_tmp");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).map_err(|_| local_finalize_err())?;

    let mut keyring_store = FileKeyringV2Store::new(&tmp_dir);
    let mut pin_store = FilePinStateStoreV2::new(&tmp_dir);
    enroll_owner(
        V2TenantId(input.tenant_id),
        V2DeviceId(input.crypto.device_id),
        V2ActorId(input.crypto.owner_actor_id),
        input.owner_pin.as_slice(),
        &input.crypto.owner_ed25519_seed,
        input.kdf_params,
        input.tier,
        secret_port,
        entropy,
        &mut keyring_store,
        &mut pin_store,
    )
    .map_err(ClientEngineError::VaultV2)?;

    let (dek_main, dek_owner) = extract_owner_deks_from_keyring(
        &keyring_store,
        secret_port,
        input.tenant_id,
        input.crypto.device_id,
        input.crypto.owner_actor_id,
        input.owner_pin.as_slice(),
    )?;

    let (recovery_code_56, recovery_bin_bytes) = if input.tier != VaultTierPolicy::HighValue {
        let mut recovery_secret = Zeroizing::new([0u8; RECOVERY_SECRET_LEN]);
        let mut nonce = [0u8; VAULT_NONCE_LEN];
        entropy
            .fill(recovery_secret.as_mut_slice())
            .map_err(ClientEngineError::Domain)?;
        entropy
            .fill(&mut nonce)
            .map_err(ClientEngineError::Domain)?;
        let bundle = RecoveryBundle::new(*dek_main, *dek_owner, *input.crypto.owner_ed25519_seed)
            .map_err(|_| local_finalize_err())?;
        let mut rec_store = FileRecoveryStore::new(&tmp_dir);
        let codes = register_recovery_bundle(
            &RegisterRecoveryRequest {
                tier: input.tier,
                tenant_id: V2TenantId(input.tenant_id),
                device_id: V2DeviceId(input.crypto.device_id),
                owner_actor_id: V2ActorId(input.crypto.owner_actor_id),
                bundle: &bundle,
                recovery_secret: &recovery_secret,
                nonce: &nonce,
            },
            &mut rec_store,
        )
        .map_err(ClientEngineError::VaultV2)?;
        let rec_bytes = std::fs::read(tmp_dir.join(VAULT_RECOVERY_BIN_FILE))
            .map_err(|_| local_finalize_err())?;
        (Some(codes.code56), Some(rec_bytes))
    } else {
        (None, None)
    };

    let mldsa_seed_blob = seal_mldsa_seed(
        &input.crypto.device_mldsa65_seed,
        &dek_main,
        &DeviceId::from_bytes(input.crypto.device_id),
        entropy,
    )
    .map_err(ClientEngineError::Domain)?;
    let device_ed_blob = seal_device_ed25519_seed(
        &input.crypto.device_ed25519_seed,
        &dek_main,
        &input.crypto.device_id,
        &input.tenant_id,
        entropy,
    )?;
    let meta_bytes = encode_meta_bytes(
        input.protection_level,
        input.tier,
        &input.crypto.device_id,
        &input.tenant_id,
    )?;
    let bundle = EnrolledStagingBundle {
        vault_meta_bytes: meta_bytes,
        vault_keyring_v2_bytes: std::fs::read(tmp_dir.join(VAULT_KEYRING_V2_FILE))
            .map_err(|_| local_finalize_err())?,
        pin_state_v2_bytes: std::fs::read(tmp_dir.join(PIN_STATE_V2_FILE))
            .map_err(|_| local_finalize_err())?,
        mldsa_seed_blob,
        device_ed25519_blob_bytes: Some(device_ed_blob),
        recovery_bin_bytes,
        device_cert_cbor: input.crypto.cert_cbor.clone(),
        device_cert_sig: input.crypto.owner_sig_ed25519,
    };
    let _ = std::fs::remove_dir_all(&tmp_dir);
    commit_enrolled_staging(input.vault_dir, &bundle)?;
    Ok(ClaimFinalizeOutcome { recovery_code_56 })
}

type ExtractedOwnerDeks = (
    Zeroizing<[u8; VAULT_DEK_LEN]>,
    Zeroizing<[u8; VAULT_DEK_LEN]>,
);

fn extract_owner_deks_from_keyring<S: DeviceSecretPort>(
    keyring_store: &FileKeyringV2Store,
    secret_port: &S,
    tenant_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    owner_actor_id: [u8; UUID_LEN],
    owner_pin: &[u8],
) -> Result<ExtractedOwnerDeks, ClientEngineError> {
    let secret = secret_port
        .device_secret()
        .map_err(ClientEngineError::Domain)?;
    let raw = keyring_store
        .load_bytes()
        .map_err(|_| local_finalize_err())?
        .ok_or_else(local_finalize_err)?;
    let keyring = decode_keyring(&raw, &secret).map_err(ClientEngineError::VaultV2)?;
    let slot = keyring
        .slots
        .iter()
        .find(|s| {
            s.actor_id.0 == owner_actor_id
                && s.role == RoleClass::Owner
                && s.status == SlotStatus::Active
        })
        .ok_or_else(local_finalize_err)?;
    let aad = build_slot_aad(
        V2TenantId(tenant_id),
        V2DeviceId(device_id),
        V2ActorId(owner_actor_id),
        RoleClass::Owner,
    );
    let mut plain = Zeroizing::new([0u8; OWNER_BUNDLE_PLAINTEXT_LEN]);
    let req = OpenBundleRequest {
        pin: owner_pin,
        device_secret: &secret,
        salt: &slot.salt,
        nonce: &slot.nonce,
        params: slot.kdf_params,
        aad: &aad,
        wrapped: &slot.wrapped_bundle,
    };
    let ok = open_bundle_into(&req, &mut *plain).map_err(ClientEngineError::VaultV2)?;
    if !ok {
        return Err(local_finalize_err());
    }
    let mut dek_main = Zeroizing::new([0u8; VAULT_DEK_LEN]);
    let mut dek_owner = Zeroizing::new([0u8; VAULT_DEK_LEN]);
    if let Some(src) = plain.get(0..VAULT_DEK_LEN) {
        dek_main.copy_from_slice(src);
    }
    if let Some(src) = plain.get(VAULT_DEK_LEN + ED25519_SEED_LEN..OWNER_BUNDLE_PLAINTEXT_LEN) {
        dek_owner.copy_from_slice(src);
    }
    Ok((dek_main, dek_owner))
}

/// Verifies the approved capability certificate and atomically finalizes a Cashier `Join`.
pub fn finalize_approved_join_local_vault<S, E>(
    input: JoinFinalizeInput<'_>,
    secret_port: &S,
    entropy: &mut E,
) -> Result<(), ClientEngineError>
where
    S: DeviceSecretPort,
    E: EntropyPort,
{
    validate_capability_cert_for_issuance(
        input.cert_cbor,
        input.owner_sig_ed25519,
        input.owner_ed25519_pub,
        &input.pending.tenant_id,
        &input.pending.actor_id,
    )
    .map_err(ClientEngineError::Domain)?;

    let secret = secret_port
        .device_secret()
        .map_err(ClientEngineError::Domain)?;
    let ids = (
        V2TenantId(input.pending.tenant_id),
        V2DeviceId(input.pending.device_id),
        V2ActorId(input.pending.actor_id),
    );
    let slot = build_cashier_key_slot(
        ids,
        input.cashier_pin.as_slice(),
        &input.pending.actor_ed25519_seed,
        input.dek_main,
        input.kdf_params,
        &secret,
        entropy,
    )?;
    let keyring = VaultKeyringV2 {
        tenant_id: ids.0,
        device_id: ids.1,
        generation: 1,
        slots: vec![slot],
    };
    let keyring_bytes = encode_keyring(&keyring, &secret).map_err(ClientEngineError::VaultV2)?;
    let pin_bytes = encode_pin_state(&PinStateV2::new_empty(ids.0, ids.1), &secret)
        .map_err(ClientEngineError::VaultV2)?;

    let mldsa_seed_blob = seal_mldsa_seed(
        &input.pending.device_mldsa65_seed,
        input.dek_main,
        &DeviceId::from_bytes(input.pending.device_id),
        entropy,
    )
    .map_err(ClientEngineError::Domain)?;
    let device_ed_blob = seal_device_ed25519_seed(
        &input.pending.device_ed25519_seed,
        input.dek_main,
        &input.pending.device_id,
        &input.pending.tenant_id,
        entropy,
    )?;
    let meta_bytes = encode_meta_bytes(
        input.protection_level,
        input.tier,
        &input.pending.device_id,
        &input.pending.tenant_id,
    )?;
    let bundle = EnrolledStagingBundle {
        vault_meta_bytes: meta_bytes,
        vault_keyring_v2_bytes: keyring_bytes,
        pin_state_v2_bytes: pin_bytes,
        mldsa_seed_blob,
        device_ed25519_blob_bytes: Some(device_ed_blob),
        recovery_bin_bytes: None,
        device_cert_cbor: input.cert_cbor.to_vec(),
        device_cert_sig: *input.owner_sig_ed25519,
    };
    commit_enrolled_staging(input.vault_dir, &bundle)?;
    clear_pending_join_file(input.vault_dir)?;
    Ok(())
}

fn build_cashier_key_slot<E: EntropyPort>(
    ids: (V2TenantId, V2DeviceId, V2ActorId),
    cashier_pin: &[u8],
    actor_ed25519_seed: &[u8; ED25519_SEED_LEN],
    dek_main: &[u8; VAULT_DEK_LEN],
    kdf_params: KdfParams,
    device_secret: &[u8; 32],
    entropy: &mut E,
) -> Result<KeySlot, ClientEngineError> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; VAULT_NONCE_LEN];
    entropy.fill(&mut salt).map_err(ClientEngineError::Domain)?;
    entropy
        .fill(&mut nonce)
        .map_err(ClientEngineError::Domain)?;
    let mut plain = Zeroizing::new([0u8; CASHIER_BUNDLE_PLAINTEXT_LEN]);
    if let Some(dst) = plain.get_mut(0..VAULT_DEK_LEN) {
        dst.copy_from_slice(dek_main);
    }
    if let Some(dst) = plain.get_mut(VAULT_DEK_LEN..VAULT_DEK_LEN + ED25519_SEED_LEN) {
        dst.copy_from_slice(actor_ed25519_seed);
    }
    let aad = build_slot_aad(ids.0, ids.1, ids.2, RoleClass::Cashier);
    let wrapped_bundle = seal_bundle(
        cashier_pin,
        device_secret,
        &salt,
        &nonce,
        kdf_params,
        &aad,
        plain.as_slice(),
    )
    .map_err(ClientEngineError::VaultV2)?;
    Ok(KeySlot {
        actor_id: ids.2,
        role: RoleClass::Cashier,
        status: SlotStatus::Active,
        kdf_params,
        salt,
        nonce,
        wrapped_bundle,
    })
}

fn encode_meta_bytes(
    level: ProtectionLevel,
    tier_policy: VaultTierPolicy,
    device_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
) -> Result<Vec<u8>, ClientEngineError> {
    let assessment = ProtectionAssessment {
        platform: VaultPlatform::Android,
        level,
        passcode: DevicePasscodeStatus::Enabled,
        tier_policy,
        required_kdf: if level == ProtectionLevel::Hardware {
            KdfParams::hardware_tier()
        } else {
            KdfParams::software_tier()
        },
        is_casual_protection: false,
        windows_fallback_reason: None,
        linux_fallback_reason: None,
    };
    let meta = VaultProtectionMeta::from_assessment(&assessment);
    let ctx = VaultContext {
        device_id,
        tenant_id,
    };
    meta.encode(&ctx).map_err(ClientEngineError::Domain)
}

fn build_initial_owner_cert_cbor(
    tenant_id: [u8; UUID_LEN],
    owner_actor_id: [u8; UUID_LEN],
    not_before: i64,
    not_after: i64,
) -> Result<Vec<u8>, ClientEngineError> {
    let nb_u64 = u64::try_from(not_before).map_err(|_| local_finalize_err())?;
    let na_u64 = u64::try_from(not_after).map_err(|_| local_finalize_err())?;
    let actions = vec![ACTION_APPROVE];
    encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&tenant_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(&owner_actor_id)),
        (KEY_ACTIONS, CborValue::TextList(actions)),
        (KEY_NOT_BEFORE, CborValue::Uint(nb_u64)),
        (KEY_NOT_AFTER, CborValue::Uint(na_u64)),
    ]))
    .map_err(ClientEngineError::Domain)
}

fn sign_capability_cert(
    owner_seed: &[u8; ED25519_SEED_LEN],
    cert_cbor: &[u8],
) -> [u8; ED25519_SIG_LEN] {
    let mut msg = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_cbor.len());
    msg.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    msg.extend_from_slice(cert_cbor);
    sign_ed25519_with_seed(owner_seed, &msg)
}

fn local_finalize_err() -> ClientEngineError {
    ClientEngineError::InvalidConfig(
        "Gagal menyimpan pengaturan vault di perangkat. Ulangi proses pendaftaran.".to_owned(),
    )
}
