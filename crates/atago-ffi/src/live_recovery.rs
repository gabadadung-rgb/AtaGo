//! Real `DeviceSignerPort` (zeroized on lock) and `ADR-0180` vault recovery helpers (`AN-1b`).

use std::path::Path;
use std::sync::{Arc, RwLock};

use atago_client_engine::onboarding::{
    open_device_ed25519_seed, DEVICE_ED25519_BLOB_FILE, VAULT_DB_FILE,
};
use atago_client_engine::{
    FileKeyringV2Store, FilePinStateStoreV2, FileRecoveryStore, FileWipeStateStore,
    OutboxDrainStatus, RecoveryVaultDb,
};
use atago_core::constants::{
    ED25519_SEED_LEN, ED25519_SIG_LEN, UUID_LEN, VAULT_DEK_LEN, VAULT_NONCE_LEN, VAULT_SALT_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::DeviceId;
use atago_core::ports::{DeviceSecretPort, EntropyPort};
use atago_core::signer::{sign_ed25519_with_seed, DeviceSignerPort};
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_v2::aad::build_slot_aad;
use atago_core::vault_v2::consts::{CASHIER_BUNDLE_PLAINTEXT_LEN, OWNER_BUNDLE_PLAINTEXT_LEN};
use atago_core::vault_v2::kek::open_bundle_into;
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
    ActorId as V2ActorId, DeviceId as V2DeviceId, RoleClass, SlotStatus, TenantId as V2TenantId,
};
use atago_core::vault_v2::wipe_state::{encode_wipe_state, WipeState, WipeStateRecord};
use zeroize::Zeroizing;

use crate::device_secret::BridgeDeviceSecretPort;
use crate::onboarding_types::FfiRecoveryOutcomeView;
use crate::types::FfiOutboxDrainStatus;
use crate::FfiClientError;

/// Real `DeviceSignerPort` that holds `device_ed25519_seed` only while unlocked and zeroizes on lock.
#[derive(Clone)]
pub struct UnlockableDeviceSigner {
    device_id: DeviceId,
    seed: Arc<RwLock<Option<Zeroizing<[u8; ED25519_SEED_LEN]>>>>,
}

impl UnlockableDeviceSigner {
    pub fn new(device_id: DeviceId) -> Self {
        Self {
            device_id,
            seed: Arc::new(RwLock::new(None)),
        }
    }

    pub fn set_seed(&self, seed: Zeroizing<[u8; ED25519_SEED_LEN]>) {
        if let Ok(mut guard) = self.seed.write() {
            *guard = Some(seed);
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.seed.write() {
            *guard = None;
        }
    }
}

impl DeviceSignerPort for UnlockableDeviceSigner {
    fn device_id(&self) -> DeviceId {
        self.device_id
    }

    fn sign_device_preimage(&self, preimage: &[u8]) -> Result<[u8; ED25519_SIG_LEN], DomainError> {
        let guard = self.seed.read().map_err(|_| DomainError::VaultLocked)?;
        let Some(seed) = guard.as_ref() else {
            return Err(DomainError::VaultLocked);
        };
        Ok(sign_ed25519_with_seed(seed, preimage))
    }
}

/// Unseals `device_ed25519.blob` using the unlocked actor's `DEK_main` and installs it into signer.
pub fn unlock_device_signer_from_keyring(
    signer: &UnlockableDeviceSigner,
    vault_dir: &Path,
    tenant_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    actor_id: [u8; UUID_LEN],
    pin: &[u8],
    secret_port: &BridgeDeviceSecretPort,
) -> Result<(), FfiClientError> {
    let blob_path = vault_dir.join(DEVICE_ED25519_BLOB_FILE);
    if !blob_path.exists() {
        return Ok(());
    }
    let blob = std::fs::read(&blob_path).map_err(|_| FfiClientError::EngineFailure {
        message: "Blob kunci perangkat tidak dapat dibaca.".to_owned(),
    })?;
    let dek_main =
        extract_dek_main_for_actor(vault_dir, tenant_id, device_id, actor_id, pin, secret_port)?;
    let seed = open_device_ed25519_seed(&blob, &dek_main, &device_id, &tenant_id).map_err(|e| {
        FfiClientError::EngineFailure {
            message: e.to_string(),
        }
    })?;
    signer.set_seed(seed);
    Ok(())
}

fn extract_dek_main_for_actor(
    vault_dir: &Path,
    tenant_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    actor_id: [u8; UUID_LEN],
    pin: &[u8],
    secret_port: &BridgeDeviceSecretPort,
) -> Result<Zeroizing<[u8; VAULT_DEK_LEN]>, FfiClientError> {
    let secret =
        secret_port
            .device_secret()
            .map_err(|_| FfiClientError::HardwareSecurityRequired {
                message: "Kunci perangkat keras tidak tersedia.".to_owned(),
            })?;
    let store = FileKeyringV2Store::new(vault_dir);
    let raw = store
        .load_bytes()
        .map_err(|_| FfiClientError::EngineFailure {
            message: "Keyring vault tidak dapat dibaca.".to_owned(),
        })?
        .ok_or_else(|| FfiClientError::EngineFailure {
            message: "Keyring vault belum tersedia.".to_owned(),
        })?;
    let keyring = decode_keyring(&raw, &secret).map_err(|_| FfiClientError::EngineFailure {
        message: "Keyring vault tidak valid.".to_owned(),
    })?;
    let slot = keyring
        .slots
        .iter()
        .find(|s| s.actor_id.0 == actor_id && s.status == SlotStatus::Active)
        .ok_or_else(|| FfiClientError::EngineFailure {
            message: "Slot aktor tidak ditemukan.".to_owned(),
        })?;
    let aad = build_slot_aad(
        V2TenantId(tenant_id),
        V2DeviceId(device_id),
        V2ActorId(actor_id),
        slot.role,
    );
    let buf_len = match slot.role {
        RoleClass::Owner => OWNER_BUNDLE_PLAINTEXT_LEN,
        RoleClass::Cashier => CASHIER_BUNDLE_PLAINTEXT_LEN,
    };
    let mut plain = Zeroizing::new(vec![0u8; buf_len]);
    let req = atago_core::vault_v2::kek::OpenBundleRequest {
        pin,
        device_secret: &secret,
        salt: &slot.salt,
        nonce: &slot.nonce,
        params: slot.kdf_params,
        aad: &aad,
        wrapped: &slot.wrapped_bundle,
    };
    let matched = open_bundle_into(&req, plain.as_mut_slice()).map_err(|_| {
        FfiClientError::EngineFailure {
            message: "Gagal membuka kunci perangkat dari keyring.".to_owned(),
        }
    })?;
    if !matched {
        return Err(FfiClientError::SessionLocked {
            message: "PIN tidak cocok.".to_owned(),
        });
    }
    let mut dek = Zeroizing::new([0u8; VAULT_DEK_LEN]);
    if let Some(src) = plain.get(0..VAULT_DEK_LEN) {
        dek.copy_from_slice(src);
    }
    Ok(dek)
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

/// Converts [`OutboxDrainStatus`] to its UniFFI view DTO.
pub fn to_ffi_outbox_drain(status: OutboxDrainStatus) -> FfiOutboxDrainStatus {
    FfiOutboxDrainStatus {
        pending_count: u64::try_from(status.pending_count).unwrap_or(0),
        sent_count: u64::try_from(status.sent_count).unwrap_or(0),
        unrecoverable_needs_recovery_count: u64::try_from(
            status.unrecoverable_needs_recovery_count,
        )
        .unwrap_or(0),
        is_outbox_drained: status.is_outbox_drained(),
    }
}
