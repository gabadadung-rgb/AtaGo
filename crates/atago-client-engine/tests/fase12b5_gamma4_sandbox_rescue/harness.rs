//! Shared V2 test harness for `12B-5γ4` (`P5` Sandbox & `P6` Phone Rescue).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

use atago_client_engine::peer_roster::{
    RosterOwnerKey, RosterOwnerKeyStatus, STORE_ROSTER_SCHEMA_V1,
};
use atago_client_engine::{
    ClientEngineCore, EnabledCapabilities, EngineRuntimeConfig, EnrollOwnerV2Request, Intent,
    OwnerSessionProof, StoreRiskTier, StoreRosterSnapshot, TimeSource, UnlockOwnerVaultV2Request,
    OWNER_HPP_CAPABILITY_ACTION, OWNER_IDLE_LOCK_TIMEOUT_SECS,
};
use atago_core::argon2id::KdfParams;
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_SEED_LEN, KDF_SECRET_LEN,
    KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID,
    VAULT_DEK_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::DeviceId;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::SoftwareEd25519DeviceSigner;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform, VaultTierPolicy,
};
use atago_core::vault_v2::consts::OWNER_BUNDLE_PLAINTEXT_LEN;
use atago_core::vault_v2::error::ClockError;
use atago_core::vault_v2::pin_policy::RequestedPinPolicy;
use atago_core::vault_v2::ports::{MonotonicClockPort, NoRecoveryRegistered};
use atago_core::vault_v2::types::ActorId as V2ActorId;
use atago_vault_store::vault_v2_store::{FileKeyringV2Store, FilePinStateStoreV2};
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

pub const TENANT_ID: [u8; 16] = [0x44; 16];
pub const OTHER_TENANT_ID: [u8; 16] = [0x99; 16];
pub const DEVICE_ID_BYTES: [u8; 16] = [0x12; 16];
pub const OWNER_SEED: [u8; 32] = [0xA1; 32];
pub const SERVER_ROSTER_SEED: [u8; 32] = [0xD4; 32];
pub const OWNER_ACTOR: V2ActorId = V2ActorId([0x31; 16]);
pub const TEST_SECRET_BYTES: [u8; KDF_SECRET_LEN] = [0x55; KDF_SECRET_LEN];
pub const BASE_UNIX_US: i64 = 1_700_000_000_000_000;
pub const BASE_MONO_US: u64 = 10_000_000;

pub type TestEngine =
    ClientEngineCore<TestSecret, HwSecurity, SoftwareEd25519DeviceSigner, DetEntropy, FakeTime>;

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
pub struct TestSecret(pub [u8; KDF_SECRET_LEN]);

impl DeviceSecretPort for TestSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new(self.0))
    }
}

#[derive(Clone, Copy)]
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

pub struct DetEntropy(pub u8);

impl EntropyPort for DetEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = self.0.wrapping_add(u8::try_from(i % 251).unwrap_or(0));
        }
        self.0 = self.0.wrapping_add(17);
        Ok(())
    }
}

#[derive(Clone)]
pub struct FakeTime {
    pub mono_us: Arc<AtomicU64>,
    pub unix_us: Arc<AtomicI64>,
}

impl TimeSource for FakeTime {
    fn now_monotonic_micros(&self) -> u64 {
        self.mono_us.load(Ordering::Relaxed)
    }
    fn now_unix_micros(&self) -> i64 {
        self.unix_us.load(Ordering::Relaxed)
    }
}

#[derive(Clone)]
pub struct FakeMonoClock(pub Arc<AtomicU64>);

impl MonotonicClockPort for FakeMonoClock {
    fn now_mono_ms(&self) -> Result<u64, ClockError> {
        Ok(self.0.load(Ordering::Relaxed))
    }
}

pub fn fast_kdf() -> KdfParams {
    KdfParams::new(8, 1, 1).unwrap_or_else(|_| KdfParams::hardware_tier())
}

pub fn owner_pub() -> [u8; 32] {
    SigningKey::from_bytes(&OWNER_SEED)
        .verifying_key()
        .to_bytes()
}

pub fn server_roster_pub() -> [u8; 32] {
    SigningKey::from_bytes(&SERVER_ROSTER_SEED)
        .verifying_key()
        .to_bytes()
}

pub fn cert_window() -> CertValidityWindow {
    CertValidityWindow::new(1_600_000_000_000_000, 1_800_000_000_000_000).unwrap()
}

pub fn make_engine(dir: &TempDir) -> (TestEngine, Arc<AtomicU64>, Arc<AtomicI64>) {
    let mono_us = Arc::new(AtomicU64::new(BASE_MONO_US));
    let unix_us = Arc::new(AtomicI64::new(BASE_UNIX_US));
    let mono_ms = Arc::new(AtomicU64::new(1_000));
    let device_id = DeviceId::from_bytes(DEVICE_ID_BYTES);
    let mut cfg = EngineRuntimeConfig::new(
        "Warung Pilot G4",
        device_id,
        TENANT_ID,
        dir.0.join("pin_state.bin"),
        dir.0.join("dek_blob.bin"),
        dir.0.join("vault.db"),
    )
    .with_trusted_owner_pub(owner_pub())
    .with_trusted_server_roster_pub(server_roster_pub())
    .with_capabilities(EnabledCapabilities::default());
    cfg.idle_timeout_secs = OWNER_IDLE_LOCK_TIMEOUT_SECS;
    let engine = ClientEngineCore::open(
        cfg,
        TestSecret(TEST_SECRET_BYTES),
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x66; ED25519_SEED_LEN])),
        DetEntropy(7),
        FakeTime {
            mono_us: Arc::clone(&mono_us),
            unix_us: Arc::clone(&unix_us),
        },
    )
    .unwrap()
    .with_monotonic_clock(Arc::new(FakeMonoClock(mono_ms)))
    .with_vault_v2_expected_kdf(fast_kdf());
    (engine, mono_us, unix_us)
}

pub fn owner_proof() -> OwnerSessionProof {
    let cert_map = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&TENANT_ID)),
        (KEY_ACTOR_ID, CborValue::Bytes(&OWNER_ACTOR.0)),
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
    let sig = SigningKey::from_bytes(&OWNER_SEED)
        .sign(&preimage)
        .to_bytes();
    OwnerSessionProof::DirectOwnerKey {
        cert_cbor,
        owner_sig_ed25519: sig,
        required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
    }
}

pub fn enroll_and_unlock_owner(engine: &mut TestEngine) {
    let res = engine.dispatch_local(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
        owner_actor_id: OWNER_ACTOR,
        owner_pin: Zeroizing::new(b"654321".to_vec()),
        owner_ed25519_seed: Zeroizing::new(OWNER_SEED),
        kdf_params: fast_kdf(),
        tier_policy: VaultTierPolicy::Standard,
        requested_policy: RequestedPinPolicy::BackoffOnly,
    }));
    assert!(res.is_ok(), "EnrollOwnerV2 failed: {res:?}");
    unlock_owner(engine);
}

pub fn unlock_owner(engine: &mut TestEngine) {
    let res = engine.dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
        actor_id: OWNER_ACTOR,
        pin: Zeroizing::new(b"654321".to_vec()),
        cert_validity: cert_window(),
        proof: owner_proof(),
    }));
    assert!(res.is_ok(), "UnlockOwnerVaultV2 failed: {res:?}");
}

pub fn signed_roster_snapshot(
    tenant_id: [u8; 16],
    roster_seq: u64,
    issued_at_us: i64,
) -> StoreRosterSnapshot {
    let mut snap = StoreRosterSnapshot {
        schema: STORE_ROSTER_SCHEMA_V1,
        tenant_id,
        roster_seq,
        issued_at_micros: issued_at_us,
        store_tier: StoreRiskTier::Standard,
        owner_keys: vec![RosterOwnerKey {
            key_id: [0x01; 16],
            ed25519_pub: owner_pub(),
            status: RosterOwnerKeyStatus::Active,
        }],
        actors: Vec::new(),
        devices: Vec::new(),
        certs: Vec::new(),
        revoked_cert_ids: std::collections::BTreeSet::new(),
        server_roster_sig: None,
    };
    let preimage = snap.signature_preimage().unwrap();
    let sig = SigningKey::from_bytes(&SERVER_ROSTER_SEED)
        .sign(&preimage)
        .to_bytes();
    snap.server_roster_sig = Some(sig);
    snap
}

pub fn read_dek_main(dir: &std::path::Path) -> [u8; VAULT_DEK_LEN] {
    use atago_core::vault_v2::pin_gate::PinGate;
    use atago_core::vault_v2::pin_policy::resolve_policy;
    use atago_core::vault_v2::ports::DeviceSecretDestroyPort;
    use atago_core::vault_v2::types::DestroyOutcome;
    struct DummyDestroy;
    impl DeviceSecretDestroyPort for DummyDestroy {
        fn destroy_device_secret(
            &mut self,
        ) -> Result<DestroyOutcome, atago_core::vault_v2::error::DestroyError> {
            Ok(DestroyOutcome::Unsupported)
        }
    }
    struct NoAnchor;
    impl atago_core::vault_v2::ports::AnchoredServerTimePort for NoAnchor {
        fn anchored_server_now_micros(&self) -> Option<i64> {
            None
        }
    }
    let pol = resolve_policy(
        VaultTierPolicy::Standard,
        RequestedPinPolicy::BackoffOnly,
        &NoRecoveryRegistered,
    )
    .unwrap();
    let gate = PinGate::new(VaultTierPolicy::Standard, pol, fast_kdf());
    let (mut kr, mut ps) = (FileKeyringV2Store::new(dir), FilePinStateStoreV2::new(dir));
    let mut dst = [0u8; OWNER_BUNDLE_PLAINTEXT_LEN];
    let clock = FakeMonoClock(Arc::new(AtomicU64::new(1_000)));
    let _ = gate
        .unlock_into(
            OWNER_ACTOR,
            b"654321",
            &mut dst,
            false,
            &TestSecret(TEST_SECRET_BYTES),
            &clock,
            &NoAnchor,
            &mut kr,
            &mut ps,
            &mut DummyDestroy,
        )
        .unwrap();
    let mut dek_main = [0u8; VAULT_DEK_LEN];
    dek_main.copy_from_slice(&dst[..VAULT_DEK_LEN]);
    dek_main
}
