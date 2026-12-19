//! Harness for `scenario_h1_pin_v2` using real `ClientEngineCore`, SQLCipher, and disk I/O.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use atago_client_engine::{
    ClientEngineCore, EnabledCapabilities, EngineRuntimeConfig, OwnerSessionProof, TimeSource,
    OWNER_HPP_CAPABILITY_ACTION,
};
use atago_core::argon2id::KdfParams;
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_SEED_LEN, KDF_SECRET_LEN,
    KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID,
};
use atago_core::error::DomainError;
use atago_core::ids::DeviceId;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::SoftwareEd25519DeviceSigner;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform, VaultTierPolicy,
};
use atago_core::vault_v2::error::{ClockError, DestroyError};
use atago_core::vault_v2::ports::{DeviceSecretDestroyPort, MonotonicClockPort};
use atago_core::vault_v2::types::DestroyOutcome;
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

pub struct TempDir(pub PathBuf);
impl TempDir {
    pub fn new(prefix: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy)]
pub struct SimSecret(pub [u8; KDF_SECRET_LEN]);
impl DeviceSecretPort for SimSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new(self.0))
    }
}

#[derive(Clone, Copy)]
pub struct SimSecurity;
impl DeviceSecurityPort for SimSecurity {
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

pub struct DetEntropy(pub u8);
impl EntropyPort for DetEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = self.0.wrapping_add(u8::try_from(i % 251).unwrap_or(0));
        }
        self.0 = self.0.wrapping_add(13);
        Ok(())
    }
}

#[derive(Clone)]
pub struct SimTime {
    pub mono_us: Arc<AtomicU64>,
    pub unix_us: Arc<AtomicU64>,
}
impl TimeSource for SimTime {
    fn now_monotonic_micros(&self) -> u64 {
        self.mono_us.load(Ordering::Relaxed)
    }
    fn now_unix_micros(&self) -> i64 {
        i64::try_from(self.unix_us.load(Ordering::Relaxed)).unwrap_or(i64::MAX)
    }
}

#[derive(Clone)]
pub struct FakeMonotonicClock(pub Arc<AtomicU64>);
impl MonotonicClockPort for FakeMonotonicClock {
    fn now_mono_ms(&self) -> Result<u64, ClockError> {
        Ok(self.0.load(Ordering::Relaxed))
    }
}

#[derive(Clone)]
pub struct SpyDestroyer(pub Arc<AtomicU64>);
impl DeviceSecretDestroyPort for SpyDestroyer {
    fn destroy_device_secret(&mut self) -> Result<DestroyOutcome, DestroyError> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(DestroyOutcome::Destroyed)
    }
}

pub fn fast_kdf() -> KdfParams {
    KdfParams::new(8, 1, 1).unwrap_or_else(|_| KdfParams::hardware_tier())
}

pub type SimEngine =
    ClientEngineCore<SimSecret, SimSecurity, SoftwareEd25519DeviceSigner, DetEntropy, SimTime>;

pub fn build_engine(
    dir: &TempDir,
    _tier: VaultTierPolicy,
    owner_seed: [u8; 32],
    seed_byte: u8,
    mono_ms: Arc<AtomicU64>,
    unix_us: Arc<AtomicU64>,
    destroy_calls: Arc<AtomicU64>,
) -> SimEngine {
    let device_id = DeviceId::from_bytes([0x41u8; 16]);
    let tenant_id = [0x42u8; 16];
    let owner_pub = SigningKey::from_bytes(&owner_seed)
        .verifying_key()
        .to_bytes();
    let cfg = EngineRuntimeConfig::new(
        "Warung Sim H1",
        device_id,
        tenant_id,
        dir.0.join("pin_state.bin"),
        dir.0.join("dek_blob.bin"),
        dir.0.join("vault.db"),
    )
    .with_trusted_owner_pub(owner_pub)
    .with_capabilities(EnabledCapabilities::default());
    let core = ClientEngineCore::open(
        cfg,
        SimSecret([0x77u8; KDF_SECRET_LEN]),
        SimSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x88u8; ED25519_SEED_LEN])),
        DetEntropy(seed_byte),
        SimTime {
            mono_us: Arc::new(AtomicU64::new(10_000_000)),
            unix_us,
        },
    )
    .unwrap();
    core.with_monotonic_clock(Arc::new(FakeMonotonicClock(mono_ms)))
        .with_device_secret_destroyer(Box::new(SpyDestroyer(destroy_calls)))
        .with_vault_v2_expected_kdf(fast_kdf())
}

pub fn owner_proof(owner_seed: [u8; 32], actor_id: [u8; 16]) -> OwnerSessionProof {
    let cert_map = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&[0x42u8; 16])),
        (KEY_ACTOR_ID, CborValue::Bytes(&actor_id)),
        (
            KEY_ACTIONS,
            CborValue::TextList(vec![OWNER_HPP_CAPABILITY_ACTION]),
        ),
        (KEY_NOT_BEFORE, CborValue::Uint(0)),
        (KEY_NOT_AFTER, CborValue::Uint(2_000_000_000_000_000)),
    ]);
    let cert_cbor = encode(&cert_map).unwrap();
    let mut preimage = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_cbor.len());
    preimage.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    preimage.extend_from_slice(&cert_cbor);
    let sig = SigningKey::from_bytes(&owner_seed)
        .sign(&preimage)
        .to_bytes();
    OwnerSessionProof::DirectOwnerKey {
        cert_cbor,
        owner_sig_ed25519: sig,
        required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
    }
}
