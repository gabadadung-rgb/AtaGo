//! Deterministic Scenario 32 harness bridging `ClientEngineCore` and `SimWorld` (ADR-0173).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

use atago_client_engine::{
    ClientEngineCore, ClientEngineError, EngineRuntimeConfig, EnrollCashierV2Request,
    EnrollOwnerV2Request, Intent, OwnerSessionProof, TimeSource, UnlockOwnerVaultV2Request,
    UnlockVaultV2Request, OWNER_HPP_CAPABILITY_ACTION,
};
use atago_core::argon2id::KdfParams;
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_SEED_LEN, KDF_SECRET_LEN,
    KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID,
    MICROS_PER_SEC, UUID_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort};
use atago_core::pos_m1::EVENT_TYPE_SALE;
use atago_core::signer::SoftwareEd25519DeviceSigner;
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform,
};
use atago_core::vault_v2::error::ClockError;
use atago_core::vault_v2::pin_policy::RequestedPinPolicy;
use atago_core::vault_v2::ports::MonotonicClockPort;
use atago_core::vault_v2::types::ActorId as V2ActorId;
use atago_sim::error::SimError;
use atago_sim::rng::{DeterministicEntropy, SimRng, SimSeed};
use atago_sim::world::SimWorld;
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

pub const BASE_WALL_MICROS: i64 = 1_750_000_000_000_000;
pub const CERT_NOT_BEFORE_US: i64 = 1_650_000_000_000_000;
pub const CERT_NOT_AFTER_US: i64 = 1_950_000_000_000_000;
pub const S32_PIN: &[u8] = b"135790";

static S32_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct TempDirGuard(PathBuf);

impl TempDirGuard {
    pub fn new(seed: u64) -> Result<Self, SimError> {
        let seq = S32_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("atago_sim_s32_{seed}_{}_{seq}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        Ok(Self(dir))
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

    pub fn tick_secs(&self, secs: u64) {
        let delta = secs.saturating_mul(MICROS_PER_SEC);
        self.mono_us.fetch_add(delta, Ordering::SeqCst);
        self.unix_us
            .fetch_add(i64::try_from(delta).unwrap_or(0), Ordering::SeqCst);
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
            total_mib: 3072,
            available_mib: 1536,
        })
    }
}

pub type S32Engine = ClientEngineCore<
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
    pub fn pub_key(&self) -> [u8; 32] {
        SigningKey::from_bytes(&self.seed)
            .verifying_key()
            .to_bytes()
    }
}

pub struct S32Harness {
    pub dir: TempDirGuard,
    pub rng: SimRng,
    pub time: ControlledTime,
    pub world: SimWorld,
    pub cert_window: CertValidityWindow,
    pub owner_seed: Zeroizing<[u8; ED25519_SEED_LEN]>,
    pub cashier: ActorSpec,
    pub owner: ActorSpec,
    pub engine: S32Engine,
    pub mono_ms: Arc<AtomicU64>,
}

pub fn map_engine_err(err: ClientEngineError) -> SimError {
    SimError::Invariant(format!("s32 client engine error: {err:?}"))
}

pub fn sign_owner_cert(
    owner_seed: &[u8; ED25519_SEED_LEN],
    tenant_id: [u8; UUID_LEN],
    actor_id: [u8; UUID_LEN],
    actions: Vec<&str>,
) -> Result<(Vec<u8>, [u8; 64]), SimError> {
    let sk = SigningKey::from_bytes(owner_seed);
    let cert_cbor = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&tenant_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(&actor_id)),
        (KEY_ACTIONS, CborValue::TextList(actions)),
        (KEY_NOT_BEFORE, CborValue::Uint(0)),
        (
            KEY_NOT_AFTER,
            CborValue::Uint(u64::try_from(CERT_NOT_AFTER_US).unwrap_or(u64::MAX)),
        ),
    ]))?;
    let mut preimage = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_cbor.len());
    preimage.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    preimage.extend_from_slice(&cert_cbor);
    let sig = sk.sign(&preimage).to_bytes();
    Ok((cert_cbor, sig))
}

pub fn setup_s32_harness(seed: u64) -> Result<S32Harness, SimError> {
    let dir = TempDirGuard::new(seed)?;
    let mut rng = SimRng::new(SimSeed(seed));
    let time = ControlledTime::new(MICROS_PER_SEC, BASE_WALL_MICROS);
    let mut world = SimWorld::new(&mut rng, BASE_WALL_MICROS)?;
    let location_id = rng.derive_uuid(b"s32_location_id");
    let cert_window = CertValidityWindow::new(CERT_NOT_BEFORE_US, CERT_NOT_AFTER_US)?;
    let owner_seed = rng.derive_ed25519_seed(b"s32_owner_root_ed25519");
    let owner_pub = SigningKey::from_bytes(&owner_seed)
        .verifying_key()
        .to_bytes();

    let cashier = ActorSpec {
        actor_id: ActorId::from_bytes(rng.derive_uuid(b"s32_cashier_actor")),
        seed: rng.derive_ed25519_seed(b"s32_cashier_ed25519"),
    };
    let owner = ActorSpec {
        actor_id: ActorId::from_bytes(rng.derive_uuid(b"s32_owner_actor")),
        seed: owner_seed.clone(),
    };

    let device_id = DeviceId::from_bytes(rng.derive_uuid(b"s32_device_id"));
    let device_seed = rng.derive_ed25519_seed(b"s32_device_ed25519");
    let device_pub = SigningKey::from_bytes(&device_seed)
        .verifying_key()
        .to_bytes();
    let secret = SeededSecret(Zeroizing::new(rng.derive_32(b"s32_device_secret")));
    let entropy = rng.fork_entropy(b"s32_device_entropy");

    let cfg = EngineRuntimeConfig::new(
        "Warung Neuro Sim",
        device_id,
        world.tenant_id(),
        dir.path().join("pin_state.bin"),
        dir.path().join("dek.blob"),
        dir.path().join("vault.db"),
    )
    .with_trusted_owner_pub(owner_pub)
    .with_location_id(location_id);

    let signer = SoftwareEd25519DeviceSigner::new(device_id, device_seed);
    struct SimMonoMs(Arc<AtomicU64>);
    impl MonotonicClockPort for SimMonoMs {
        fn now_mono_ms(&self) -> Result<u64, ClockError> {
            Ok(self.0.load(Ordering::Relaxed))
        }
    }
    let mono_ms = Arc::new(AtomicU64::new(1_000));
    let fast = KdfParams::new(8, 1, 1).unwrap_or_else(|_| KdfParams::hardware_tier());
    let mut engine = ClientEngineCore::open(cfg, secret, HwSecurity, signer, entropy, time.clone())
        .map_err(map_engine_err)?
        .with_monotonic_clock(Arc::new(SimMonoMs(Arc::clone(&mono_ms))))
        .with_vault_v2_expected_kdf(fast);
    engine
        .dispatch_local(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
            owner_actor_id: V2ActorId(*owner.actor_id.as_bytes()),
            owner_pin: Zeroizing::new(S32_PIN.to_vec()),
            owner_ed25519_seed: owner_seed.clone(),
            kdf_params: fast,
            tier_policy: VaultTierPolicy::HighValue,
            requested_policy: RequestedPinPolicy::WipeAfter(5),
        }))
        .map_err(|(e, _)| map_engine_err(e))?;
    let (init_cert, init_sig) = sign_owner_cert(
        &owner_seed,
        world.tenant_id(),
        *owner.actor_id.as_bytes(),
        vec![EVENT_TYPE_SALE, OWNER_HPP_CAPABILITY_ACTION],
    )?;
    engine
        .dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(*owner.actor_id.as_bytes()),
            pin: Zeroizing::new(S32_PIN.to_vec()),
            cert_validity: cert_window,
            proof: OwnerSessionProof::DirectOwnerKey {
                cert_cbor: init_cert,
                owner_sig_ed25519: init_sig,
                required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }))
        .map_err(|(e, _)| map_engine_err(e))?;
    engine
        .dispatch_local(Intent::EnrollCashierV2(EnrollCashierV2Request {
            cashier_actor_id: V2ActorId(*cashier.actor_id.as_bytes()),
            cashier_pin: Zeroizing::new(b"112233".to_vec()),
            cashier_ed25519_seed: cashier.seed.clone(),
            kdf_params: fast,
        }))
        .map_err(|(e, _)| map_engine_err(e))?;
    let _ = engine.lock_shift_change();
    engine
        .dispatch_local(Intent::UnlockVaultV2(UnlockVaultV2Request {
            actor_id: V2ActorId(*cashier.actor_id.as_bytes()),
            pin: Zeroizing::new(b"112233".to_vec()),
            cert_validity: cert_window,
        }))
        .map_err(|(e, _)| map_engine_err(e))?;

    let mldsa_pub = engine.device_mldsa65_public_key().map_err(map_engine_err)?;
    world.enroll_device(device_id, device_pub, mldsa_pub);
    world.enroll_actor_with_cert(
        cashier.actor_id,
        cashier.pub_key(),
        &[EVENT_TYPE_SALE],
        cert_window,
    )?;
    world.enroll_actor_with_cert(
        owner.actor_id,
        owner.pub_key(),
        &[EVENT_TYPE_SALE, OWNER_HPP_CAPABILITY_ACTION],
        cert_window,
    )?;

    Ok(S32Harness {
        dir,
        rng,
        time,
        world,
        cert_window,
        owner_seed,
        cashier,
        owner,
        engine,
        mono_ms,
    })
}
