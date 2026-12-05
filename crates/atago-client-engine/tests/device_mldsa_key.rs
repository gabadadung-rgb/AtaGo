//! Public ML-DSA-65 key reader on the engine handle (Fase 12A B4.7 test support).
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

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use atago_client_engine::{
    ActorCredentials, ClientEngineError, ClientEngineHandle, EngineRuntimeConfig, Intent,
    ProvisionVaultRequest, TimeSource, UnlockVaultRequest,
};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{ED25519_SEED_LEN, KDF_SECRET_LEN, MLDSA65_PUBKEY_LEN, UUID_LEN};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner};
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform,
};
use zeroize::Zeroizing;

const NOW_US: i64 = 1_800_000_000_000_000;
const MICROS_PER_MINUTE: i64 = 60_000_000;
const TENANT_ID: [u8; UUID_LEN] = [0x71; UUID_LEN];
const DEVICE_A: [u8; UUID_LEN] = [0xA1; UUID_LEN];
const DEVICE_A_SEED: [u8; ED25519_SEED_LEN] = [0x5A; ED25519_SEED_LEN];

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let id = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "atago_device_mldsa_key_{}_{}",
            std::process::id(),
            id
        ));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct FixedTime;

impl TimeSource for FixedTime {
    fn now_monotonic_micros(&self) -> u64 {
        2_000_000
    }

    fn now_unix_micros(&self) -> i64 {
        NOW_US + MICROS_PER_MINUTE
    }
}

struct TestSecret;

impl DeviceSecretPort for TestSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new([0x55; KDF_SECRET_LEN]))
    }
}

struct HwSecurity;

impl DeviceSecurityPort for HwSecurity {
    fn platform(&self) -> VaultPlatform {
        VaultPlatform::Linux
    }

    fn protection_level(&self) -> ProtectionLevel {
        ProtectionLevel::Hardware
    }

    fn passcode_status(&self) -> DevicePasscodeStatus {
        DevicePasscodeStatus::Enabled
    }

    fn memory_stats(&self) -> Option<DeviceMemoryMib> {
        Some(DeviceMemoryMib {
            total_mib: 4096,
            available_mib: 2048,
        })
    }
}

struct TestEntropy(u8);

impl EntropyPort for TestEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), DomainError> {
        for byte in bytes {
            self.0 = self.0.wrapping_add(19);
            *byte = self.0;
        }
        Ok(())
    }
}

fn spawn_engine(dir: &TempDirGuard) -> Result<ClientEngineHandle, ClientEngineError> {
    let device_id = DeviceId::from_bytes(DEVICE_A);
    let config = EngineRuntimeConfig::new(
        "ML-DSA key reader test",
        device_id,
        TENANT_ID,
        dir.0.join("pin.bin"),
        dir.0.join("dek.blob"),
        dir.0.join("vault.db"),
    );
    ClientEngineHandle::spawn(
        config,
        TestSecret,
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new(DEVICE_A_SEED)),
        TestEntropy(7),
        FixedTime,
    )
}

async fn unlock(engine: &ClientEngineHandle) -> Result<(), Box<dyn std::error::Error>> {
    engine
        .dispatch(Intent::UnlockVault(UnlockVaultRequest {
            pin: Zeroizing::new(b"123456".to_vec()),
            actor: ActorCredentials {
                signer: SoftwareEd25519ActorSigner::new(
                    ActorId::from_bytes([0xD1; UUID_LEN]),
                    Zeroizing::new([0xD2; ED25519_SEED_LEN]),
                ),
                cert_validity: CertValidityWindow::new(
                    NOW_US - MICROS_PER_MINUTE,
                    NOW_US + 30 * MICROS_PER_MINUTE,
                )?,
            },
        }))
        .await?;
    Ok(())
}

#[tokio::test]
async fn reader_fails_closed_while_vault_is_locked() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new()?;
    let engine = spawn_engine(&dir)?;
    // Not provisioned: no guard yet.
    assert!(matches!(
        engine.device_mldsa65_public_key().await,
        Err(ClientEngineError::VaultLocked)
    ));
    engine
        .dispatch(Intent::ProvisionVault(ProvisionVaultRequest {
            pin: Zeroizing::new(b"123456".to_vec()),
        }))
        .await?;
    // Provisioned but still locked.
    assert!(matches!(
        engine.device_mldsa65_public_key().await,
        Err(ClientEngineError::VaultLocked)
    ));
    engine.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn reader_returns_stable_public_key_when_unlocked_and_closes_after_lock(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new()?;
    let engine = spawn_engine(&dir)?;
    engine
        .dispatch(Intent::ProvisionVault(ProvisionVaultRequest {
            pin: Zeroizing::new(b"123456".to_vec()),
        }))
        .await?;
    unlock(&engine).await?;

    let first = engine.device_mldsa65_public_key().await?;
    let second = engine.device_mldsa65_public_key().await?;
    assert_eq!(first, second);
    assert_ne!(first, [0u8; MLDSA65_PUBKEY_LEN]);

    engine.dispatch(Intent::LockShiftChange).await?;
    assert!(matches!(
        engine.device_mldsa65_public_key().await,
        Err(ClientEngineError::VaultLocked | ClientEngineError::SessionLocked(_))
    ));
    engine.shutdown().await;
    Ok(())
}
