//! Owner public-anchor persistence, capability proof, and `ADR-0180` recovery (`ADR-0183`).

use std::path::Path;

use atago_client_engine::onboarding::VAULT_DB_FILE;
use atago_client_engine::{
    FileKeyringV2Store, FilePinStateStoreV2, FileRecoveryStore, FileWipeStateStore,
    OutboxDrainStatus, OwnerSessionProof, RecoveryVaultDb, OWNER_HPP_CAPABILITY_ACTION,
};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_PUBKEY_LEN, ED25519_SEED_LEN,
    ED25519_SIG_LEN, KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA,
    KEY_TENANT_ID, UUID_LEN, VAULT_DEK_LEN, VAULT_NONCE_LEN, VAULT_SALT_LEN,
};
use atago_core::ports::EntropyPort;
use atago_core::signer::sign_ed25519_with_seed;
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_v2::keyring_codec::decode_keyring;
use atago_core::vault_v2::ports::{KeyringV2StorePort, RecoveryStorePort, WipeStateStorePort};
use atago_core::vault_v2::recovery_mode::{
    resolve_recovery_mode, KeyringStatus, RecoveryModeDecision, RecoveryModeInput,
};
use atago_core::vault_v2::recovery_ops::{
    open_recovery_drain_only, reset_owner_pin_with_recovery, OpenDrainRequest, ResetPinPorts,
    ResetPinRequest,
};
use atago_core::vault_v2::types::{
    DeviceId as V2DeviceId, RoleClass, SlotStatus, TenantId as V2TenantId,
};
use atago_core::vault_v2::wipe_state::{encode_wipe_state, WipeState, WipeStateRecord};
use atago_ffi::device_secret::BridgeDeviceSecretPort;
use atago_ffi::live_recovery::{open_actor_bundle, OWNER_PUB_ANCHOR_FILE};
use atago_ffi::onboarding_types::FfiRecoveryOutcomeView;
use atago_ffi::FfiClientError;
use zeroize::Zeroizing;

const OWNER_PROOF_SKEW_US: i64 = 60_000_000;
const OWNER_PROOF_TTL_US: i64 = 3_600_000_000;

/// Atomically persists the Owner public key written at genesis/claim finalization.
pub fn persist_owner_pub_anchor(
    vault_dir: &Path,
    owner_pub: &[u8; ED25519_PUBKEY_LEN],
) -> Result<(), FfiClientError> {
    let tmp = vault_dir.join(format!("{OWNER_PUB_ANCHOR_FILE}.tmp"));
    let fail = || FfiClientError::EngineFailure {
        message: "Kunci publik pemilik tidak dapat disimpan di perangkat.".to_owned(),
    };
    std::fs::write(&tmp, owner_pub).map_err(|_| fail())?;
    std::fs::rename(&tmp, vault_dir.join(OWNER_PUB_ANCHOR_FILE)).map_err(|_| fail())
}

/// Builds the Owner capability proof for `UnlockOwnerVaultV2` from the PIN-gated Owner seed.
///
/// On PIN mismatch an intentionally invalid proof is returned so `PinGate` still counts the
/// failure and applies backoff / wipe policy (no un-throttled PIN oracle).
pub fn build_owner_session_proof(
    vault_dir: &Path,
    tenant_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    actor_id: [u8; UUID_LEN],
    pin: &[u8],
    secret_port: &BridgeDeviceSecretPort,
    now_unix_us: i64,
) -> Result<OwnerSessionProof, FfiClientError> {
    let opened = open_actor_bundle(vault_dir, tenant_id, device_id, actor_id, pin, secret_port)?;
    let seed_slice = opened
        .plain
        .get(VAULT_DEK_LEN..VAULT_DEK_LEN + ED25519_SEED_LEN)
        .filter(|_| opened.matched && opened.role == RoleClass::Owner);
    let Some(seed_slice) = seed_slice else {
        return Ok(OwnerSessionProof::DirectOwnerKey {
            cert_cbor: Vec::new(),
            owner_sig_ed25519: [0u8; ED25519_SIG_LEN],
            required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
        });
    };
    let mut seed = Zeroizing::new([0u8; ED25519_SEED_LEN]);
    seed.copy_from_slice(seed_slice);
    let cert_err = || FfiClientError::EngineFailure {
        message: "Pembukaan sesi pemilik gagal: sertifikat kapabilitas tidak dapat dibuat."
            .to_owned(),
    };
    let not_before =
        u64::try_from(now_unix_us.saturating_sub(OWNER_PROOF_SKEW_US)).map_err(|_| cert_err())?;
    let not_after =
        u64::try_from(now_unix_us.saturating_add(OWNER_PROOF_TTL_US)).map_err(|_| cert_err())?;
    let cert_cbor = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&tenant_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(&actor_id)),
        (
            KEY_ACTIONS,
            CborValue::TextList(vec![OWNER_HPP_CAPABILITY_ACTION]),
        ),
        (KEY_NOT_BEFORE, CborValue::Uint(not_before)),
        (KEY_NOT_AFTER, CborValue::Uint(not_after)),
    ]))
    .map_err(|_| cert_err())?;
    let mut preimage = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_cbor.len());
    preimage.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    preimage.extend_from_slice(&cert_cbor);
    let owner_sig_ed25519 = sign_ed25519_with_seed(&seed, &preimage);
    Ok(OwnerSessionProof::DirectOwnerKey {
        cert_cbor,
        owner_sig_ed25519,
        required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
    })
}

/// Real recovery execution context persisted while in `RecoveryDrainOnly`.
pub struct RecoveryContext<'a> {
    pub vault_dir: &'a Path,
    pub tier: VaultTierPolicy,
    pub tenant_id: [u8; UUID_LEN],
    pub device_id: [u8; UUID_LEN],
    pub recovery_code: &'a str,
    pub new_pin: &'a [u8],
}

/// Result of running real `ADR-0180` recovery.
pub struct ExecutedRecovery {
    pub outcome: FfiRecoveryOutcomeView,
    pub drain_status: Option<OutboxDrainStatus>,
}

/// Executes real recovery via `resolve_recovery_mode`, `reset_owner_pin_with_recovery`,
/// and `open_recovery_drain_only` + `RecoveryVaultDb::purge_for_recovery_drain`.
pub fn execute_real_recovery(
    ctx: &RecoveryContext<'_>,
    secret_port: &BridgeDeviceSecretPort,
    entropy: &mut dyn EntropyPort,
) -> Result<ExecutedRecovery, FfiClientError> {
    if ctx.tier == VaultTierPolicy::HighValue {
        return Err(FfiClientError::HardwareSecurityRequired {
            message: "Vault kelas HighValue tidak mengizinkan pemulihan lokal.".to_owned(),
        });
    }
    let secret_opt = secret_port.load_existing_zeroized()?;
    let rec_store = FileRecoveryStore::new(ctx.vault_dir);
    let mut wipe_store = FileWipeStateStore::new(ctx.vault_dir);
    let mut keyring_store = FileKeyringV2Store::new(ctx.vault_dir);
    let vault_db_path = ctx.vault_dir.join(VAULT_DB_FILE);

    let keyring_status = classify_keyring_status(&keyring_store, secret_opt.as_deref());
    let wipe_state_status = atago_client_engine::recovery_flow::classify_wipe_state_status(
        &wipe_store,
        secret_opt.as_deref(),
        ctx.tenant_id,
        ctx.device_id,
    );
    let decision = resolve_recovery_mode(RecoveryModeInput {
        tier: ctx.tier,
        device_secret_present: secret_opt.is_some(),
        wipe_state_status,
        keyring_status,
        recovery_file_present: rec_store.exists(),
        vault_db_present: vault_db_path.is_file(),
    });

    match decision {
        RecoveryModeDecision::ResetPinAndContinueAllowed => {
            run_reset_pin(
                ctx,
                secret_port,
                &mut keyring_store,
                &rec_store,
                &wipe_store,
                entropy,
            )?;
            Ok(ExecutedRecovery {
                outcome: FfiRecoveryOutcomeView::ResetPinAndContinue,
                drain_status: None,
            })
        }
        RecoveryModeDecision::RecoveryDrainOnly => {
            let drain_status = run_recovery_drain(
                ctx,
                secret_opt.as_deref(),
                &rec_store,
                &mut wipe_store,
                &vault_db_path,
            )?;
            Ok(ExecutedRecovery {
                outcome: FfiRecoveryOutcomeView::RecoveryDrainOnly,
                drain_status: Some(drain_status),
            })
        }
        _ => Err(FfiClientError::EngineFailure {
            message: "Status vault tidak mengizinkan pemulihan lokal.".to_owned(),
        }),
    }
}

fn classify_keyring_status(store: &FileKeyringV2Store, secret: Option<&[u8; 32]>) -> KeyringStatus {
    let raw = match store.load_bytes() {
        Ok(Some(b)) => b,
        Ok(None) => return KeyringStatus::Absent,
        Err(_) => return KeyringStatus::InvalidOrNoActiveOwner,
    };
    let Some(sec) = secret else {
        return KeyringStatus::InvalidOrNoActiveOwner;
    };
    match decode_keyring(&raw, sec) {
        Ok(kr)
            if kr
                .slots
                .iter()
                .any(|s| s.role == RoleClass::Owner && s.status == SlotStatus::Active) =>
        {
            KeyringStatus::ValidOwnerActive
        }
        Ok(_) | Err(_) => KeyringStatus::InvalidOrNoActiveOwner,
    }
}

fn run_reset_pin(
    ctx: &RecoveryContext<'_>,
    secret_port: &BridgeDeviceSecretPort,
    keyring_store: &mut FileKeyringV2Store,
    rec_store: &FileRecoveryStore,
    wipe_store: &FileWipeStateStore,
    entropy: &mut dyn EntropyPort,
) -> Result<(), FfiClientError> {
    let mut pin_state_store = FilePinStateStoreV2::new(ctx.vault_dir);
    let mut new_salt = [0u8; VAULT_SALT_LEN];
    let mut new_nonce = [0u8; VAULT_NONCE_LEN];
    entropy
        .fill(&mut new_salt)
        .map_err(|_| FfiClientError::EngineFailure {
            message: "Entropi perangkat tidak tersedia.".to_owned(),
        })?;
    entropy
        .fill(&mut new_nonce)
        .map_err(|_| FfiClientError::EngineFailure {
            message: "Entropi perangkat tidak tersedia.".to_owned(),
        })?;
    let mut ports = ResetPinPorts {
        secret_port,
        keyring_store,
        pin_state_store: &mut pin_state_store,
        recovery_store: rec_store,
        wipe_state_store: wipe_store,
    };
    reset_owner_pin_with_recovery(
        &ResetPinRequest {
            tier: ctx.tier,
            tenant_id: V2TenantId(ctx.tenant_id),
            device_id: V2DeviceId(ctx.device_id),
            recovery_code: ctx.recovery_code,
            new_owner_pin: ctx.new_pin,
            new_salt,
            new_nonce,
        },
        &mut ports,
    )
    .map_err(|e| FfiClientError::InvalidInput {
        message: e.to_string(),
    })
}

fn run_recovery_drain(
    ctx: &RecoveryContext<'_>,
    device_secret: Option<&[u8; 32]>,
    rec_store: &FileRecoveryStore,
    wipe_store: &mut FileWipeStateStore,
    vault_db_path: &Path,
) -> Result<OutboxDrainStatus, FfiClientError> {
    let (_header, drain_keys) = open_recovery_drain_only(
        &OpenDrainRequest {
            tier: ctx.tier,
            tenant_id: V2TenantId(ctx.tenant_id),
            device_id: V2DeviceId(ctx.device_id),
            recovery_code: ctx.recovery_code,
            device_secret,
        },
        rec_store,
        wipe_store,
    )
    .map_err(|e| FfiClientError::InvalidInput {
        message: e.to_string(),
    })?;
    if let Some(secret) = device_secret {
        let record = WipeStateRecord {
            tenant_id: V2TenantId(ctx.tenant_id),
            device_id: V2DeviceId(ctx.device_id),
            state: WipeState::RecoveryDrainOnly,
        };
        let encoded = encode_wipe_state(&record, secret);
        wipe_store
            .persist_bytes(&encoded)
            .map_err(|_| FfiClientError::EngineFailure {
                message: "Gagal menulis status pemulihan drain.".to_owned(),
            })?;
    }
    let mut db = RecoveryVaultDb::open(vault_db_path, drain_keys.dek_main()).map_err(|_| {
        FfiClientError::EngineFailure {
            message: "Gagal membuka vault.db dengan kunci pemulihan.".to_owned(),
        }
    })?;
    let _warnings = db
        .purge_for_recovery_drain()
        .map_err(|_| FfiClientError::EngineFailure {
            message: "Gagal membersihkan data sementara saat pemulihan drain.".to_owned(),
        })?;
    db.outbox_drain_status()
        .map_err(|_| FfiClientError::EngineFailure {
            message: "Gagal membaca status outbox saat pemulihan drain.".to_owned(),
        })
}
