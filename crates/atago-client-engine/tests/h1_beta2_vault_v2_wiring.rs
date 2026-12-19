//! Integration tests for `atago-client-engine` `vault_v2` wiring (`ADR-0176` Rev. 3, D3a + D3b).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use atago_client_engine::{
    build_pin_backoff_alert, ChangeOwnerPinV2Request, ClientEngineCore, ClientEngineError,
    EnabledCapabilities, EngineRuntimeConfig, EnrollCashierV2Request, EnrollOwnerV2Request, Intent,
    OperationalAlertKind, OwnerSessionProof, ProvisionVaultRequest, RecoveryActionKind,
    RevokeCashierSlotV2Request, SessionRoleKind, TimeSource, UnlockOwnerVaultV2Request,
    UnlockVaultV2Request,
};
use atago_core::argon2id::KdfParams;
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{ED25519_SEED_LEN, KDF_SECRET_LEN};
use atago_core::error::DomainError;
use atago_core::ids::DeviceId;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::SoftwareEd25519DeviceSigner;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform, VaultTierPolicy,
};
use atago_core::vault_v2::consts::PIN_STATE_V1_MAGIC;
use atago_core::vault_v2::error::{ClockError, VaultV2Error};
use atago_core::vault_v2::pin_policy::RequestedPinPolicy;
use atago_core::vault_v2::ports::MonotonicClockPort;
use atago_core::vault_v2::types::ActorId as V2ActorId;
use atago_vault_store::constants::VAULT_META_FILE_NAME;
use atago_vault_store::vault_v2_store::KEYRING_V2_FILE_NAME;
use zeroize::Zeroizing;

struct TempDir(PathBuf);
impl TempDir {
    fn new(prefix: &str) -> Self {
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
struct TestSecret([u8; KDF_SECRET_LEN]);
impl DeviceSecretPort for TestSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new(self.0))
    }
}

#[derive(Clone, Copy)]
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

struct DetEntropy(u8);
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
struct FakeTime {
    mono_us: Arc<AtomicU64>,
    unix_us: i64,
}
impl TimeSource for FakeTime {
    fn now_monotonic_micros(&self) -> u64 {
        self.mono_us.load(Ordering::Relaxed)
    }
    fn now_unix_micros(&self) -> i64 {
        self.unix_us
    }
}

#[derive(Clone)]
struct FakeMonoClock(Arc<AtomicU64>);
impl MonotonicClockPort for FakeMonoClock {
    fn now_mono_ms(&self) -> Result<u64, ClockError> {
        Ok(self.0.load(Ordering::Relaxed))
    }
}

fn fast_kdf() -> KdfParams {
    KdfParams::new(8, 1, 1).unwrap_or_else(|_| KdfParams::hardware_tier())
}

fn make_engine(
    dir: &TempDir,
    owner_pub: [u8; 32],
    mono: Arc<AtomicU64>,
) -> ClientEngineCore<TestSecret, HwSecurity, SoftwareEd25519DeviceSigner, DetEntropy, FakeTime> {
    let device_id = DeviceId::from_bytes([0x11u8; 16]);
    let tenant_id = [0x22u8; 16];
    let cfg = EngineRuntimeConfig::new(
        "Warung H1",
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
        TestSecret([0x55u8; KDF_SECRET_LEN]),
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x66u8; ED25519_SEED_LEN])),
        DetEntropy(7),
        FakeTime {
            mono_us: Arc::new(AtomicU64::new(10_000_000)),
            unix_us: 1_700_000_000_000_000,
        },
    );
    assert!(core.is_ok());
    core.unwrap()
        .with_monotonic_clock(Arc::new(FakeMonoClock(mono)))
        .with_vault_v2_expected_kdf(fast_kdf())
}

fn owner_proof(
    owner_seed: [u8; 32],
    tenant_id: [u8; 16],
    _device_id: [u8; 16],
    actor_id: [u8; 16],
) -> OwnerSessionProof {
    use atago_client_engine::OWNER_HPP_CAPABILITY_ACTION;
    use atago_core::cbor::{encode, CborValue};
    use atago_core::constants::{
        CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, KEY_ACTIONS, KEY_ACTOR_ID,
        KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID,
    };
    use ed25519_dalek::{Signer, SigningKey};

    let cert_map = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&tenant_id)),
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

#[test]
fn v2_full_lifecycle_anti_downgrade_and_owner_dek_zeroize() {
    let dir = TempDir::new("h1_beta2_lifecycle");
    let mono = Arc::new(AtomicU64::new(1_000));
    let owner_seed = [0xA1u8; 32];
    let owner_pub = ed25519_dalek::SigningKey::from_bytes(&owner_seed)
        .verifying_key()
        .to_bytes();
    let owner_id = V2ActorId([0x31u8; 16]);
    let cashier_id = V2ActorId([0x32u8; 16]);
    let cert_window =
        CertValidityWindow::new(1_600_000_000_000_000, 1_800_000_000_000_000).unwrap();

    let mut engine = make_engine(&dir, owner_pub, Arc::clone(&mono));
    let enroll = engine.dispatch_local(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
        owner_actor_id: owner_id,
        owner_pin: Zeroizing::new(b"654321".to_vec()),
        owner_ed25519_seed: Zeroizing::new(owner_seed),
        kdf_params: fast_kdf(),
        tier_policy: VaultTierPolicy::Standard,
        requested_policy: RequestedPinPolicy::BackoffOnly,
    }));
    assert!(enroll.is_ok(), "enroll failed: {enroll:?}");
    assert!(dir.0.join(KEYRING_V2_FILE_NAME).exists());
    assert!(dir.0.join(VAULT_META_FILE_NAME).exists());

    let proof = owner_proof(owner_seed, [0x22u8; 16], [0x11u8; 16], owner_id.0);
    let unlock_owner =
        engine.dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: owner_id,
            pin: Zeroizing::new(b"654321".to_vec()),
            cert_validity: cert_window,
            proof: proof.clone(),
        }));
    assert!(
        unlock_owner.is_ok(),
        "unlock owner failed: {unlock_owner:?}"
    );
    assert_eq!(engine.session_role(), Some(SessionRoleKind::Owner));
    assert!(engine.has_owner_dek_page());

    let enroll_cashier = engine.dispatch_local(Intent::EnrollCashierV2(EnrollCashierV2Request {
        cashier_actor_id: cashier_id,
        cashier_pin: Zeroizing::new(b"112233".to_vec()),
        cashier_ed25519_seed: Zeroizing::new([0xB2u8; 32]),
        kdf_params: fast_kdf(),
    }));
    assert!(
        enroll_cashier.is_ok(),
        "enroll cashier failed: {enroll_cashier:?}"
    );

    let _ = engine.dispatch_local(Intent::DowngradeToCashier);
    assert!(
        !engine.has_owner_dek_page(),
        "owner_dek_page must zeroize on downgrade"
    );

    let unlock_cashier = engine.dispatch_local(Intent::UnlockVaultV2(UnlockVaultV2Request {
        actor_id: cashier_id,
        pin: Zeroizing::new(b"112233".to_vec()),
        cert_validity: cert_window,
    }));
    assert!(
        unlock_cashier.is_ok(),
        "unlock cashier failed: {unlock_cashier:?}"
    );
    assert_eq!(engine.session_role(), Some(SessionRoleKind::Cashier));
    assert!(!engine.has_owner_dek_page());

    let _ = engine.dispatch_local(Intent::LockShiftChange);
    assert!(!engine.has_owner_dek_page());

    let revoke = engine.dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
        actor_id: owner_id,
        pin: Zeroizing::new(b"654321".to_vec()),
        cert_validity: cert_window,
        proof,
    }));
    assert!(revoke.is_ok());
    assert!(engine
        .dispatch_local(Intent::RevokeCashierSlotV2(RevokeCashierSlotV2Request {
            cashier_actor_id: cashier_id,
        }))
        .is_ok());

    let change_pin = engine.dispatch_local(Intent::ChangeOwnerPinV2(ChangeOwnerPinV2Request {
        owner_actor_id: owner_id,
        old_pin: Zeroizing::new(b"654321".to_vec()),
        new_pin: Zeroizing::new(b"778899".to_vec()),
    }));
    assert!(
        change_pin.is_ok(),
        "change_owner_pin failed: {change_pin:?}"
    );

    let throttled = engine.dispatch_local(Intent::ChangeOwnerPinV2(ChangeOwnerPinV2Request {
        owner_actor_id: owner_id,
        old_pin: Zeroizing::new(b"778899".to_vec()),
        new_pin: Zeroizing::new(b"998877".to_vec()),
    }));
    assert!(matches!(
        throttled,
        Err((ClientEngineError::OwnerPinChangeThrottled { .. }, _))
    ));

    // Anti-downgrade: missing vault_meta.bin must fail closed.
    let _ = fs::remove_file(dir.0.join(VAULT_META_FILE_NAME));
    let missing_meta = engine.dispatch_local(Intent::UnlockVaultV2(UnlockVaultV2Request {
        actor_id: owner_id,
        pin: Zeroizing::new(b"778899".to_vec()),
        cert_validity: cert_window,
    }));
    assert!(matches!(
        missing_meta,
        Err((ClientEngineError::Domain(DomainError::InvalidVaultMeta), _))
    ));
}

#[test]
fn legacy_v1_and_mixed_generation_fail_closed() {
    let dir = TempDir::new("h1_beta2_mixed");
    let mono = Arc::new(AtomicU64::new(1_000));
    let owner_pub = ed25519_dalek::SigningKey::from_bytes(&[0x44u8; 32])
        .verifying_key()
        .to_bytes();
    let mut engine = make_engine(&dir, owner_pub, mono);
    assert!(engine
        .dispatch_local(Intent::ProvisionVault(ProvisionVaultRequest {
            pin: Zeroizing::new(b"123456".to_vec()),
        }))
        .is_ok());

    let res = engine.dispatch_local(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
        owner_actor_id: V2ActorId([0x31u8; 16]),
        owner_pin: Zeroizing::new(b"654321".to_vec()),
        owner_ed25519_seed: Zeroizing::new([0xA1u8; 32]),
        kdf_params: fast_kdf(),
        tier_policy: VaultTierPolicy::Standard,
        requested_policy: RequestedPinPolicy::BackoffOnly,
    }));
    assert!(matches!(
        res,
        Err((
            ClientEngineError::VaultV2(
                VaultV2Error::MixedGenerations | VaultV2Error::LegacyPinState
            ),
            _
        ))
    ));
    let pin_state_bytes = fs::read(dir.0.join("pin_state.bin")).unwrap();
    assert!(pin_state_bytes.starts_with(&PIN_STATE_V1_MAGIC));
}

#[test]
fn diagnostics_pin_backoff_alert_is_neutral_and_zero_hpp() {
    let alert = build_pin_backoff_alert(30_000);
    assert_eq!(alert.kind, OperationalAlertKind::PinBackoffActive);
    assert_eq!(alert.action, RecoveryActionKind::WaitForPinBackoff);
    let lower = alert.message.to_lowercase();
    assert!(lower.contains("30"));
    assert!(!lower.contains("hpp"));
    assert!(!lower.contains("margin"));
    assert!(!lower.contains("slot"));
}
