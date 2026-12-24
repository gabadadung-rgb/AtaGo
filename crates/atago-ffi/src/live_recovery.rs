//! Real `DeviceSignerPort` (zeroized on lock) and neutral keyring/anchor helpers (`AN-1b`, `ADR-0183`).

use std::path::Path;
use std::sync::{Arc, RwLock};

use atago_client_engine::onboarding::{open_device_ed25519_seed, DEVICE_ED25519_BLOB_FILE};
use atago_client_engine::{FileKeyringV2Store, OutboxDrainStatus};
use atago_core::constants::{
    ED25519_PUBKEY_LEN, ED25519_SEED_LEN, ED25519_SIG_LEN, UUID_LEN, VAULT_DEK_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::DeviceId;
use atago_core::ports::DeviceSecretPort;
use atago_core::signer::DeviceSignerPort;
use atago_core::vault_v2::aad::build_slot_aad;
use atago_core::vault_v2::consts::{CASHIER_BUNDLE_PLAINTEXT_LEN, OWNER_BUNDLE_PLAINTEXT_LEN};
use atago_core::vault_v2::kek::open_bundle_into;
use atago_core::vault_v2::keyring_codec::decode_keyring;
use atago_core::vault_v2::ports::KeyringV2StorePort;
use atago_core::vault_v2::types::{
    ActorId as V2ActorId, DeviceId as V2DeviceId, RoleClass, SlotStatus, TenantId as V2TenantId,
};
use zeroize::Zeroizing;

use crate::device_secret::BridgeDeviceSecretPort;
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
        Ok(atago_core::signer::sign_ed25519_with_seed(seed, preimage))
    }
}

/// Unlocks `device_ed25519.bin` using `DEK_main` extracted from the active keyring slot.
pub fn unlock_device_signer_from_keyring(
    signer: &UnlockableDeviceSigner,
    vault_dir: &Path,
    tenant_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    actor_id: [u8; UUID_LEN],
    pin: &[u8],
    secret_port: &BridgeDeviceSecretPort,
) -> Result<(), FfiClientError> {
    let dek_main =
        extract_dek_main_for_actor(vault_dir, tenant_id, device_id, actor_id, pin, secret_port)?;
    let blob_path = vault_dir.join(DEVICE_ED25519_BLOB_FILE);
    let blob = std::fs::read(&blob_path).map_err(|_| FfiClientError::EngineFailure {
        message: "Berkas kunci penandatangan perangkat tidak ditemukan.".to_owned(),
    })?;
    let seed =
        open_device_ed25519_seed(&blob, &dek_main, &device_id, &tenant_id).map_err(|_| {
            FfiClientError::EngineFailure {
                message: "Kunci penandatangan perangkat gagal didekripsi.".to_owned(),
            }
        })?;
    signer.set_seed(seed);
    Ok(())
}

/// Decrypted keyring slot bundle returned by [`open_actor_bundle`].
pub struct OpenedActorBundle {
    pub role: RoleClass,
    pub plain: Zeroizing<Vec<u8>>,
    pub matched: bool,
}

/// Opens an active keyring slot bundle with `pin` and the hardware device secret.
pub fn open_actor_bundle(
    vault_dir: &Path,
    tenant_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    actor_id: [u8; UUID_LEN],
    pin: &[u8],
    secret_port: &BridgeDeviceSecretPort,
) -> Result<OpenedActorBundle, FfiClientError> {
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
            message:
                "Pembukaan kunci perangkat dari keyring gagal: format paket kunci tidak cocok."
                    .to_owned(),
        }
    })?;
    Ok(OpenedActorBundle {
        role: slot.role,
        plain,
        matched,
    })
}

fn extract_dek_main_for_actor(
    vault_dir: &Path,
    tenant_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    actor_id: [u8; UUID_LEN],
    pin: &[u8],
    secret_port: &BridgeDeviceSecretPort,
) -> Result<Zeroizing<[u8; VAULT_DEK_LEN]>, FfiClientError> {
    let opened = open_actor_bundle(vault_dir, tenant_id, device_id, actor_id, pin, secret_port)?;
    if !opened.matched {
        return Err(FfiClientError::SessionLocked {
            message: "PIN tidak cocok.".to_owned(),
        });
    }
    let mut dek = Zeroizing::new([0u8; VAULT_DEK_LEN]);
    if let Some(src) = opened.plain.get(0..VAULT_DEK_LEN) {
        dek.copy_from_slice(src);
    }
    Ok(dek)
}

/// File storing the Owner's public Ed25519 key (public verification trust anchor).
pub const OWNER_PUB_ANCHOR_FILE: &str = "owner_ed25519.pub";

/// Loads the persisted Owner public key; `Ok(None)` when absent (legacy enrollment).
pub fn load_owner_pub_anchor(
    vault_dir: &Path,
) -> Result<Option<[u8; ED25519_PUBKEY_LEN]>, FfiClientError> {
    let path = vault_dir.join(OWNER_PUB_ANCHOR_FILE);
    if !path.exists() {
        return Ok(None);
    }
    let bytes = std::fs::read(&path).map_err(|_| FfiClientError::EngineFailure {
        message: "Kunci publik pemilik tidak dapat dibaca.".to_owned(),
    })?;
    let arr: [u8; ED25519_PUBKEY_LEN] =
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| FfiClientError::EngineFailure {
                message: "Berkas kunci publik pemilik rusak.".to_owned(),
            })?;
    Ok(Some(arr))
}

/// Returns the role of the active keyring slot for `actor_id`.
pub fn actor_role_for_slot(
    vault_dir: &Path,
    actor_id: [u8; UUID_LEN],
    secret_port: &BridgeDeviceSecretPort,
) -> Result<RoleClass, FfiClientError> {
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
    keyring
        .slots
        .iter()
        .find(|s| s.actor_id.0 == actor_id && s.status == SlotStatus::Active)
        .map(|s| s.role)
        .ok_or_else(|| FfiClientError::EngineFailure {
            message: "Slot aktor tidak ditemukan.".to_owned(),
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
