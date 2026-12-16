//! Controlled time, secret, security, and actor helper types for Scenario 31 (PPOB).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

use atago_client_engine::{
    ActorCredentials, ClientEngineCore, StepUpApproverCredentials, TimeSource,
};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{ED25519_SEED_LEN, KDF_SECRET_LEN, MICROS_PER_SEC};
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::ActorId;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort};
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner};
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform,
};
use atago_sim::error::SimError;
use atago_sim::rng::DeterministicEntropy;
use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct TempDirGuard(PathBuf);

impl TempDirGuard {
    pub fn new(seed: u64) -> Result<Self, SimError> {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("atago_sim_s31_{seed}_{}_{seq}", std::process::id()));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
pub struct ControlledTime {
    mono_us: Arc<AtomicU64>,
    unix_us: Arc<AtomicI64>,
}

impl ControlledTime {
    pub fn new(mono: u64, unix: i64) -> Self {
        Self {
            mono_us: Arc::new(AtomicU64::new(mono)),
            unix_us: Arc::new(AtomicI64::new(unix)),
        }
    }

    pub fn advance_seconds(&self, secs: u64) {
        let delta = secs.saturating_mul(MICROS_PER_SEC);
        self.mono_us.fetch_add(delta, Ordering::SeqCst);
        self.unix_us
            .fetch_add(i64::try_from(delta).unwrap_or(0), Ordering::SeqCst);
    }

    pub fn mono(&self) -> MonotonicMicros {
        MonotonicMicros(self.mono_us.load(Ordering::SeqCst))
    }

    pub fn unix(&self) -> i64 {
        self.unix_us.load(Ordering::SeqCst)
    }
}

impl TimeSource for ControlledTime {
    fn now_monotonic_micros(&self) -> u64 {
        self.mono_us.load(Ordering::SeqCst)
    }

    fn now_unix_micros(&self) -> i64 {
        self.unix_us.load(Ordering::SeqCst)
    }
}

pub struct SeededSecret(pub Zeroizing<[u8; KDF_SECRET_LEN]>);

impl DeviceSecretPort for SeededSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(self.0.clone())
    }
}

pub struct HwSecurity;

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

pub type S31Engine = ClientEngineCore<
    SeededSecret,
    HwSecurity,
    SoftwareEd25519DeviceSigner,
    DeterministicEntropy,
    ControlledTime,
>;

pub struct ActorSpec {
    pub actor_id: ActorId,
    pub seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
}

impl ActorSpec {
    pub fn credentials(&self, cert_validity: CertValidityWindow) -> ActorCredentials {
        ActorCredentials {
            signer: SoftwareEd25519ActorSigner::new(self.actor_id, self.seed.clone()),
            cert_validity,
        }
    }

    pub fn step_up(&self) -> StepUpApproverCredentials {
        StepUpApproverCredentials {
            signer: SoftwareEd25519ActorSigner::new(self.actor_id, self.seed.clone()),
        }
    }

    pub fn signer(&self) -> SoftwareEd25519ActorSigner {
        SoftwareEd25519ActorSigner::new(self.actor_id, self.seed.clone())
    }

    pub fn pub_key(&self) -> [u8; 32] {
        SigningKey::from_bytes(&self.seed)
            .verifying_key()
            .to_bytes()
    }
}
