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

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

use atago_client_engine::{
    ClientEngineCore, EngineRuntimeConfig, EnrollCashierV2Request, EnrollOwnerV2Request, Intent,
    OwnerSessionProof, TimeSource, UnlockOwnerVaultV2Request, UnlockVaultV2Request,
    OWNER_HPP_CAPABILITY_ACTION,
};
use atago_core::argon2id::KdfParams;
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_SEED_LEN, KDF_SECRET_LEN,
    KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID, UUID_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::DeviceId;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::SoftwareEd25519DeviceSigner;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform, VaultTierPolicy,
};
use atago_core::vault_v2::pin_policy::RequestedPinPolicy;
use atago_core::vault_v2::types::ActorId as V2ActorId;
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

static SEQ: AtomicU64 = AtomicU64::new(1);

pub const TENANT_ID: [u8; UUID_LEN] = [0x33; UUID_LEN];
pub const DEVICE_ID_BYTES: [u8; UUID_LEN] = [0x44; UUID_LEN];
pub const CASHIER_ACTOR_BYTES: [u8; UUID_LEN] = [0x55; UUID_LEN];
pub const OWNER_ACTOR_BYTES: [u8; UUID_LEN] = [0x66; UUID_LEN];
pub const OWNER_SEED: [u8; ED25519_SEED_LEN] = [0x11; ED25519_SEED_LEN];
pub const DEVICE_SEED: [u8; ED25519_SEED_LEN] = [0x22; ED25519_SEED_LEN];
pub const CASHIER_SEED: [u8; ED25519_SEED_LEN] = [0x77; ED25519_SEED_LEN];
pub const BASE_UNIX_US: i64 = 1_750_000_000_000_000;
pub const DAY_US: i64 = 86_400_000_000;

pub type TestEngine = ClientEngineCore<
    TestSecret,
    HwSecurity,
    SoftwareEd25519DeviceSigner,
    DetEntropy,
    ControlledClock,
>;

pub struct TempDirGuard(pub PathBuf);

impl TempDirGuard {
    pub fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("atago_12b5a_{tag}_{}_{}", std::process::id(), seq));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
pub struct ControlledClock {
    pub mono: Arc<AtomicU64>,
    pub unix: Arc<AtomicI64>,
}

impl ControlledClock {
    pub fn new(mono: u64, unix: i64) -> Self {
        Self {
            mono: Arc::new(AtomicU64::new(mono)),
            unix: Arc::new(AtomicI64::new(unix)),
        }
    }
}

impl TimeSource for ControlledClock {
    fn now_monotonic_micros(&self) -> u64 {
        self.mono.load(Ordering::Relaxed)
    }

    fn now_unix_micros(&self) -> i64 {
        self.unix.load(Ordering::Relaxed)
    }
}

pub struct TestSecret(pub [u8; KDF_SECRET_LEN]);

impl DeviceSecretPort for TestSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new(self.0))
    }
}

pub struct HwSecurity;

impl DeviceSecurityPort for HwSecurity {
    fn platform(&self) -> VaultPlatform {
        VaultPlatform::Android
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

pub struct DetEntropy(pub u64);

impl EntropyPort for DetEntropy {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), DomainError> {
        for slot in dest.iter_mut() {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            *slot = (z ^ (z >> 31)) as u8;
        }
        Ok(())
    }
}

pub fn sign_cert(
    owner_sk: &SigningKey,
    actor_id: [u8; UUID_LEN],
    actions: Vec<&str>,
) -> Result<(Vec<u8>, [u8; 64]), Box<dyn std::error::Error>> {
    let map = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&TENANT_ID)),
        (KEY_ACTOR_ID, CborValue::Bytes(&actor_id)),
        (KEY_ACTIONS, CborValue::TextList(actions)),
        (KEY_NOT_BEFORE, CborValue::Uint(0)),
        (
            KEY_NOT_AFTER,
            CborValue::Uint((BASE_UNIX_US + 30 * DAY_US) as u64),
        ),
    ]);
    let cert_cbor = encode(&map)?;
    let mut preimage = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_cbor.len());
    preimage.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    preimage.extend_from_slice(&cert_cbor);
    let sig = owner_sk.sign(&preimage).to_bytes();
    Ok((cert_cbor, sig))
}

fn fast_kdf() -> KdfParams {
    KdfParams::new(8, 1, 1).unwrap_or_else(|_| KdfParams::hardware_tier())
}

pub fn open_provisioned_engine(
    tmp: &TempDirGuard,
    clock: ControlledClock,
) -> Result<TestEngine, Box<dyn std::error::Error>> {
    let owner_pub = SigningKey::from_bytes(&OWNER_SEED)
        .verifying_key()
        .to_bytes();
    let device_id = DeviceId::from_bytes(DEVICE_ID_BYTES);
    let cfg = EngineRuntimeConfig::new(
        "Toko Sembako Pilot",
        device_id,
        TENANT_ID,
        tmp.0.join("pin.bin"),
        tmp.0.join("dek.bin"),
        tmp.0.join("vault.db"),
    )
    .with_trusted_owner_pub(owner_pub)
    .with_location_id([0x99; UUID_LEN]);

    let mut engine = ClientEngineCore::open(
        cfg,
        TestSecret([0xAA; KDF_SECRET_LEN]),
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new(DEVICE_SEED)),
        DetEntropy(7),
        clock,
    )?
    .with_vault_v2_expected_kdf(fast_kdf());
    engine
        .dispatch_local(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
            owner_actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            owner_pin: Zeroizing::new(b"123456".to_vec()),
            owner_ed25519_seed: Zeroizing::new(OWNER_SEED),
            kdf_params: fast_kdf(),
            tier_policy: VaultTierPolicy::Standard,
            requested_policy: RequestedPinPolicy::BackoffOnly,
        }))
        .map_err(|(err, _)| err)?;
    unlock_owner(&mut engine)?;
    engine
        .dispatch_local(Intent::EnrollCashierV2(EnrollCashierV2Request {
            cashier_actor_id: V2ActorId(CASHIER_ACTOR_BYTES),
            cashier_pin: Zeroizing::new(b"112233".to_vec()),
            cashier_ed25519_seed: Zeroizing::new(CASHIER_SEED),
            kdf_params: fast_kdf(),
        }))
        .map_err(|(err, _)| err)?;
    let _ = engine.lock_shift_change();
    Ok(engine)
}

pub fn unlock_cashier(engine: &mut TestEngine) -> Result<(), Box<dyn std::error::Error>> {
    let validity = CertValidityWindow::new(0, BASE_UNIX_US + 30 * DAY_US)?;
    engine
        .dispatch_local(Intent::UnlockVaultV2(UnlockVaultV2Request {
            actor_id: V2ActorId(CASHIER_ACTOR_BYTES),
            pin: Zeroizing::new(b"112233".to_vec()),
            cert_validity: validity,
        }))
        .map_err(|(err, _)| err)?;
    Ok(())
}

pub fn unlock_owner(engine: &mut TestEngine) -> Result<(), Box<dyn std::error::Error>> {
    let owner_sk = SigningKey::from_bytes(&OWNER_SEED);
    let owner_pub = owner_sk.verifying_key().to_bytes();
    let validity = CertValidityWindow::new(0, BASE_UNIX_US + 30 * DAY_US)?;
    let (cert_cbor, owner_sig_ed25519) = sign_cert(
        &owner_sk,
        OWNER_ACTOR_BYTES,
        vec![OWNER_HPP_CAPABILITY_ACTION],
    )?;
    engine
        .dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: Zeroizing::new(b"123456".to_vec()),
            cert_validity: validity,
            proof: OwnerSessionProof::OwnerSignedDelegation {
                cert_cbor,
                owner_sig_ed25519,
                owner_pub,
                required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }))
        .map_err(|(err, _)| err)?;
    Ok(())
}
