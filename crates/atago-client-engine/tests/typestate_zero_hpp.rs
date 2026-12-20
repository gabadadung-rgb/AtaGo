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

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;

use atago_client_engine::peer_roster::{
    RosterActorEntry, RosterCertEntry, RosterOwnerKey, RosterOwnerKeyStatus, StoreRiskTier,
    StoreRosterSnapshot, STORE_ROSTER_SCHEMA_V1,
};
use atago_client_engine::{
    Cashier, ClientEngineCore, ClientEngineError, EngineEvent, EngineRuntimeConfig,
    EnrollCashierV2Request, EnrollOwnerV2Request, Intent, Owner, OwnerCostItemView,
    OwnerMarginSummary, OwnerSessionProof, Session, SessionLockReason, SessionRoleKind, TimeSource,
    UnlockOwnerVaultV2Request, UnlockVaultV2Request, VaultUiStatus, OWNER_HPP_CAPABILITY_ACTION,
};
use atago_core::actor_record::ActorStatus;
use atago_core::argon2id::KdfParams;
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_SEED_LEN, KDF_SECRET_LEN,
    KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID, UUID_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, ItemId};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::pos_m1::EVENT_TYPE_SALE;
use atago_core::signer::SoftwareEd25519DeviceSigner;
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform,
};
use atago_core::vault_v2::pin_policy::RequestedPinPolicy;
use atago_core::vault_v2::types::ActorId as V2ActorId;
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

const TENANT_ID: [u8; UUID_LEN] = [0x41; UUID_LEN];
const DEVICE_ID_BYTES: [u8; UUID_LEN] = [0x42; UUID_LEN];
const OWNER_ACTOR_BYTES: [u8; UUID_LEN] = [0x43; UUID_LEN];
const MANAGER_ACTOR_BYTES: [u8; UUID_LEN] = [0x44; UUID_LEN];
const CASHIER_ACTOR_BYTES: [u8; UUID_LEN] = [0x45; UUID_LEN];
const OWNER_SEED: [u8; ED25519_SEED_LEN] = [0x51; ED25519_SEED_LEN];
const REVOKED_OWNER_SEED: [u8; ED25519_SEED_LEN] = [0x52; ED25519_SEED_LEN];
const MANAGER_SEED: [u8; ED25519_SEED_LEN] = [0x53; ED25519_SEED_LEN];
const CASHIER_SEED: [u8; ED25519_SEED_LEN] = [0x54; ED25519_SEED_LEN];
const SERVER_ROSTER_SEED: [u8; ED25519_SEED_LEN] = [0x55; ED25519_SEED_LEN];
const DEVICE_SEED: [u8; ED25519_SEED_LEN] = [0x56; ED25519_SEED_LEN];
const BASE_UNIX_US: i64 = 1_750_000_000_000_000;
const DAY_US: i64 = 86_400_000_000;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{id}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct ControlledClock {
    mono_us: Arc<AtomicU64>,
    unix_us: Arc<AtomicI64>,
}

impl ControlledClock {
    fn new(mono: u64, unix: i64) -> Self {
        Self {
            mono_us: Arc::new(AtomicU64::new(mono)),
            unix_us: Arc::new(AtomicI64::new(unix)),
        }
    }

    fn set_mono(&self, val: u64) {
        self.mono_us.store(val, Ordering::SeqCst);
    }

    fn advance_mono(&self, delta_us: u64) {
        self.mono_us.fetch_add(delta_us, Ordering::SeqCst);
    }
}

impl TimeSource for ControlledClock {
    fn now_monotonic_micros(&self) -> u64 {
        self.mono_us.load(Ordering::SeqCst)
    }

    fn now_unix_micros(&self) -> i64 {
        self.unix_us.load(Ordering::SeqCst)
    }
}

struct TestSecret([u8; KDF_SECRET_LEN]);

impl DeviceSecretPort for TestSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new(self.0))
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

struct DetEntropy(u8);

impl EntropyPort for DetEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), DomainError> {
        for slot in buf.iter_mut() {
            self.0 = self.0.wrapping_add(17);
            *slot = self.0;
        }
        Ok(())
    }
}

type TestEngine = ClientEngineCore<
    TestSecret,
    HwSecurity,
    SoftwareEd25519DeviceSigner,
    DetEntropy,
    ControlledClock,
>;

fn test_pin() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(b"123456".to_vec())
}

fn sign_capability_cert(
    actor_bytes: [u8; UUID_LEN],
    actions: &[&str],
    not_before: i64,
    not_after: i64,
    signer_seed: [u8; ED25519_SEED_LEN],
) -> Result<(Vec<u8>, [u8; 64]), DomainError> {
    let nb = u64::try_from(not_before).map_err(|_| DomainError::InvalidTimestamp)?;
    let na = u64::try_from(not_after).map_err(|_| DomainError::InvalidTimestamp)?;
    let cert_cbor = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&TENANT_ID)),
        (KEY_ACTOR_ID, CborValue::Bytes(&actor_bytes)),
        (KEY_ACTIONS, CborValue::TextList(actions.to_vec())),
        (KEY_NOT_BEFORE, CborValue::Uint(nb)),
        (KEY_NOT_AFTER, CborValue::Uint(na)),
    ]))?;
    let mut preimage = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_cbor.len());
    preimage.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    preimage.extend_from_slice(&cert_cbor);
    let sig = SigningKey::from_bytes(&signer_seed)
        .sign(&preimage)
        .to_bytes();
    Ok((cert_cbor, sig))
}

fn open_provisioned_engine(
    dir: &TempDirGuard,
    clock: ControlledClock,
) -> Result<TestEngine, Box<dyn std::error::Error>> {
    let device_id = DeviceId::from_bytes(DEVICE_ID_BYTES);
    let owner_pub = SigningKey::from_bytes(&OWNER_SEED)
        .verifying_key()
        .to_bytes();
    let cfg = EngineRuntimeConfig::new(
        "Warung Uji K1",
        device_id,
        TENANT_ID,
        dir.0.join("pin_state.bin"),
        dir.0.join("vault_dek.blob"),
        dir.0.join("pos.sqlite"),
    )
    .with_trusted_owner_pub(owner_pub);
    let fast = KdfParams::new(8, 1, 1).unwrap_or_else(|_| KdfParams::hardware_tier());
    let mut engine = ClientEngineCore::open(
        cfg,
        TestSecret([0x77; KDF_SECRET_LEN]),
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new(DEVICE_SEED)),
        DetEntropy(3),
        clock,
    )?
    .with_vault_v2_expected_kdf(fast);
    engine
        .dispatch_local(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
            owner_actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            owner_pin: test_pin(),
            owner_ed25519_seed: Zeroizing::new(OWNER_SEED),
            kdf_params: fast,
            tier_policy: VaultTierPolicy::Standard,
            requested_policy: RequestedPinPolicy::BackoffOnly,
        }))
        .map_err(|(err, _)| err)?;
    let (init_cert, init_sig) = sign_capability_cert(
        OWNER_ACTOR_BYTES,
        &[OWNER_HPP_CAPABILITY_ACTION],
        BASE_UNIX_US - DAY_US,
        BASE_UNIX_US + 30 * DAY_US,
        OWNER_SEED,
    )?;
    let validity = CertValidityWindow::new(BASE_UNIX_US - DAY_US, BASE_UNIX_US + 30 * DAY_US)?;
    engine
        .dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: test_pin(),
            cert_validity: validity,
            proof: OwnerSessionProof::DirectOwnerKey {
                cert_cbor: init_cert,
                owner_sig_ed25519: init_sig,
                required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }))
        .map_err(|(err, _)| err)?;
    engine
        .dispatch_local(Intent::EnrollCashierV2(EnrollCashierV2Request {
            cashier_actor_id: V2ActorId(CASHIER_ACTOR_BYTES),
            cashier_pin: Zeroizing::new(b"112233".to_vec()),
            cashier_ed25519_seed: Zeroizing::new(CASHIER_SEED),
            kdf_params: fast,
        }))
        .map_err(|(err, _)| err)?;
    let _ = engine.lock_shift_change();
    Ok(engine)
}

#[test]
fn unlock_vault_opens_cashier_session_and_denies_owner_operations(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("k1_cashier")?;
    let clock = ControlledClock::new(1_000, BASE_UNIX_US);
    let mut engine = open_provisioned_engine(&dir, clock)?;

    let validity = CertValidityWindow::new(BASE_UNIX_US - DAY_US, BASE_UNIX_US + 30 * DAY_US)?;
    let out = engine
        .dispatch_local(Intent::UnlockVaultV2(UnlockVaultV2Request {
            actor_id: V2ActorId(CASHIER_ACTOR_BYTES),
            pin: Zeroizing::new(b"112233".to_vec()),
            cert_validity: validity,
        }))
        .map_err(|(err, _)| err)?;
    assert_eq!(out.state.vault_status, VaultUiStatus::Unlocked);
    assert_eq!(engine.session_role(), Some(SessionRoleKind::Cashier));
    let cashier_session: &Session<Cashier> = engine
        .active_cashier_session()
        .ok_or("active_cashier_session harus Some")?;
    assert_eq!(cashier_session.role_kind(), SessionRoleKind::Cashier);
    assert_eq!(
        engine.active_owner_session().err(),
        Some(ClientEngineError::OwnerRoleRequired)
    );

    let load_res = engine.dispatch_local(Intent::LoadOwnerCostItems {
        items: vec![OwnerCostItemView::with_computed_margin(
            ItemId::from_bytes([0x01; 16]),
            Some(4_000),
            Some(6_000),
            0,
            BASE_UNIX_US,
        )?],
    });
    assert!(matches!(
        load_res,
        Err((ClientEngineError::OwnerRoleRequired, _))
    ));
    Ok(())
}

#[test]
fn direct_owner_key_requires_valid_unrevoked_cert_and_fails_closed(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("k1_direct_owner")?;
    let clock = ControlledClock::new(1_000, BASE_UNIX_US);
    let mut engine = open_provisioned_engine(&dir, clock)?;

    // 1. Cashier key presenting DirectOwnerKey proof MUST fail closed even with a valid cert.
    let (cashier_cert, cashier_sig) = sign_capability_cert(
        CASHIER_ACTOR_BYTES,
        &[OWNER_HPP_CAPABILITY_ACTION],
        BASE_UNIX_US - DAY_US,
        BASE_UNIX_US + DAY_US,
        CASHIER_SEED,
    )?;
    let validity = CertValidityWindow::new(BASE_UNIX_US - DAY_US, BASE_UNIX_US + 30 * DAY_US)?;
    let bad_key_res =
        engine.dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(CASHIER_ACTOR_BYTES),
            pin: test_pin(),
            cert_validity: validity,
            proof: OwnerSessionProof::DirectOwnerKey {
                cert_cbor: cashier_cert,
                owner_sig_ed25519: cashier_sig,
                required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }));
    assert!(bad_key_res.is_err());
    assert_eq!(engine.view_state().vault_status, VaultUiStatus::Locked);

    // 2. Owner key carrying only a cashier `"sale"` capability cert MUST fail closed.
    let (sale_only_cert, sale_only_sig) = sign_capability_cert(
        OWNER_ACTOR_BYTES,
        &[EVENT_TYPE_SALE],
        BASE_UNIX_US - DAY_US,
        BASE_UNIX_US + DAY_US,
        OWNER_SEED,
    )?;
    let wrong_action_res =
        engine.dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: test_pin(),
            cert_validity: validity,
            proof: OwnerSessionProof::DirectOwnerKey {
                cert_cbor: sale_only_cert.clone(),
                owner_sig_ed25519: sale_only_sig,
                required_action: EVENT_TYPE_SALE.to_owned(),
            },
        }));
    assert!(matches!(
        wrong_action_res,
        Err((ClientEngineError::OwnerRoleRequired, _))
    ));
    assert_eq!(engine.view_state().vault_status, VaultUiStatus::Locked);

    let wrong_cert_action_res =
        engine.dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: test_pin(),
            cert_validity: validity,
            proof: OwnerSessionProof::DirectOwnerKey {
                cert_cbor: sale_only_cert,
                owner_sig_ed25519: sale_only_sig,
                required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }));
    assert!(matches!(
        wrong_cert_action_res,
        Err((ClientEngineError::OwnerRoleRequired, _))
    ));
    assert_eq!(engine.view_state().vault_status, VaultUiStatus::Locked);

    // 3. Expired owner cert MUST fail closed.
    let (expired_cert, expired_sig) = sign_capability_cert(
        OWNER_ACTOR_BYTES,
        &[OWNER_HPP_CAPABILITY_ACTION],
        BASE_UNIX_US - 5 * DAY_US,
        BASE_UNIX_US - 1,
        OWNER_SEED,
    )?;
    let expired_res =
        engine.dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: test_pin(),
            cert_validity: validity,
            proof: OwnerSessionProof::DirectOwnerKey {
                cert_cbor: expired_cert,
                owner_sig_ed25519: expired_sig,
                required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }));
    assert!(matches!(
        expired_res,
        Err((ClientEngineError::OwnerRoleRequired, _))
    ));
    assert_eq!(engine.view_state().vault_status, VaultUiStatus::Locked);

    // 4. Valid DirectOwnerKey + valid owner capability cert succeeds.
    let (valid_cert, valid_sig) = sign_capability_cert(
        OWNER_ACTOR_BYTES,
        &[OWNER_HPP_CAPABILITY_ACTION],
        BASE_UNIX_US - DAY_US,
        BASE_UNIX_US + 5 * DAY_US,
        OWNER_SEED,
    )?;
    engine
        .dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: test_pin(),
            cert_validity: validity,
            proof: OwnerSessionProof::DirectOwnerKey {
                cert_cbor: valid_cert.clone(),
                owner_sig_ed25519: valid_sig,
                required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }))
        .map_err(|(err, _)| err)?;
    assert_eq!(engine.session_role(), Some(SessionRoleKind::Owner));

    // 5. Load a roster revoking this DirectOwnerKey cert, lock, and verify re-unlock fails closed.
    let server_sk = SigningKey::from_bytes(&SERVER_ROSTER_SEED);
    let server_pub = server_sk.verifying_key().to_bytes();
    let owner_pub = SigningKey::from_bytes(&OWNER_SEED)
        .verifying_key()
        .to_bytes();
    let cert_id = [0x99; UUID_LEN];
    let mut revoked_ids = BTreeSet::new();
    revoked_ids.insert(cert_id);
    let mut roster = StoreRosterSnapshot {
        schema: STORE_ROSTER_SCHEMA_V1,
        tenant_id: TENANT_ID,
        roster_seq: 1,
        issued_at_micros: BASE_UNIX_US,
        store_tier: StoreRiskTier::Standard,
        owner_keys: vec![RosterOwnerKey {
            key_id: [0x01; UUID_LEN],
            ed25519_pub: owner_pub,
            status: RosterOwnerKeyStatus::Active,
        }],
        devices: Vec::new(),
        actors: vec![RosterActorEntry {
            actor_id: ActorId::from_bytes(OWNER_ACTOR_BYTES),
            ed25519_pub: owner_pub,
            status: ActorStatus::Active,
        }],
        certs: vec![RosterCertEntry {
            cert_id,
            subject_actor_id: ActorId::from_bytes(OWNER_ACTOR_BYTES),
            cert_cbor: valid_cert.clone(),
            owner_sig_ed25519: valid_sig,
            revoked: true,
        }],
        revoked_cert_ids: revoked_ids,
        server_roster_sig: None,
    };
    let roster_preimage = roster.signature_preimage()?;
    roster.server_roster_sig = Some(server_sk.sign(&roster_preimage).to_bytes());
    engine
        .dispatch_local(Intent::LoadStoreRoster {
            snapshot: roster,
            trusted_server_roster_pub: Some(server_pub),
        })
        .map_err(|(err, _)| err)?;
    let _ = engine.lock_shift_change();

    let revoked_res =
        engine.dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: test_pin(),
            cert_validity: validity,
            proof: OwnerSessionProof::DirectOwnerKey {
                cert_cbor: valid_cert,
                owner_sig_ed25519: valid_sig,
                required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }));
    assert!(matches!(
        revoked_res,
        Err((ClientEngineError::OwnerRoleRequired, _))
    ));
    assert_eq!(engine.view_state().vault_status, VaultUiStatus::Locked);
    Ok(())
}

fn open_manager_v2_engine(
    dir: &TempDirGuard,
    clock: ControlledClock,
) -> Result<TestEngine, Box<dyn std::error::Error>> {
    let device_id = DeviceId::from_bytes(DEVICE_ID_BYTES);
    let owner_pub = SigningKey::from_bytes(&OWNER_SEED)
        .verifying_key()
        .to_bytes();
    let cfg = EngineRuntimeConfig::new(
        "Warung Uji K1 Mgr",
        device_id,
        TENANT_ID,
        dir.0.join("pin_state.bin"),
        dir.0.join("vault_dek.blob"),
        dir.0.join("pos.sqlite"),
    )
    .with_trusted_owner_pub(owner_pub);
    let fast = KdfParams::new(8, 1, 1).unwrap_or_else(|_| KdfParams::hardware_tier());
    let mut engine = ClientEngineCore::open(
        cfg,
        TestSecret([0x77; KDF_SECRET_LEN]),
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new(DEVICE_SEED)),
        DetEntropy(3),
        clock,
    )?
    .with_vault_v2_expected_kdf(fast);
    engine
        .dispatch_local(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
            owner_actor_id: V2ActorId(MANAGER_ACTOR_BYTES),
            owner_pin: test_pin(),
            owner_ed25519_seed: Zeroizing::new(MANAGER_SEED),
            kdf_params: fast,
            tier_policy: VaultTierPolicy::Standard,
            requested_policy: RequestedPinPolicy::BackoffOnly,
        }))
        .map_err(|(err, _)| err)?;
    let (init_cert, init_sig) = sign_capability_cert(
        MANAGER_ACTOR_BYTES,
        &[OWNER_HPP_CAPABILITY_ACTION],
        BASE_UNIX_US - DAY_US,
        BASE_UNIX_US + 30 * DAY_US,
        OWNER_SEED,
    )?;
    let validity = CertValidityWindow::new(BASE_UNIX_US - DAY_US, BASE_UNIX_US + 30 * DAY_US)?;
    engine
        .dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(MANAGER_ACTOR_BYTES),
            pin: test_pin(),
            cert_validity: validity,
            proof: OwnerSessionProof::OwnerSignedDelegation {
                cert_cbor: init_cert,
                owner_sig_ed25519: init_sig,
                owner_pub,
                required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }))
        .map_err(|(err, _)| err)?;
    engine
        .dispatch_local(Intent::EnrollCashierV2(EnrollCashierV2Request {
            cashier_actor_id: V2ActorId(CASHIER_ACTOR_BYTES),
            cashier_pin: Zeroizing::new(b"112233".to_vec()),
            cashier_ed25519_seed: Zeroizing::new(CASHIER_SEED),
            kdf_params: fast,
        }))
        .map_err(|(err, _)| err)?;
    let _ = engine.lock_shift_change();
    Ok(engine)
}

#[test]
fn delegation_downgrade_idle_lock_and_zero_hpp_invariants() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = TempDirGuard::new("k1_delegation")?;
    let clock = ControlledClock::new(10_000, BASE_UNIX_US);
    let mut engine = open_manager_v2_engine(&dir, clock.clone())?;
    let validity = CertValidityWindow::new(BASE_UNIX_US - DAY_US, BASE_UNIX_US + 30 * DAY_US)?;

    let owner_pub = SigningKey::from_bytes(&OWNER_SEED)
        .verifying_key()
        .to_bytes();
    let revoked_owner_pub = SigningKey::from_bytes(&REVOKED_OWNER_SEED)
        .verifying_key()
        .to_bytes();
    let manager_pub = SigningKey::from_bytes(&MANAGER_SEED)
        .verifying_key()
        .to_bytes();
    let server_sk = SigningKey::from_bytes(&SERVER_ROSTER_SEED);
    let server_pub = server_sk.verifying_key().to_bytes();

    // Bootstrap-unlock briefly as cashier to persist authoritative StoreRosterSnapshot.
    engine
        .dispatch_local(Intent::UnlockVaultV2(UnlockVaultV2Request {
            actor_id: V2ActorId(CASHIER_ACTOR_BYTES),
            pin: Zeroizing::new(b"112233".to_vec()),
            cert_validity: validity,
        }))
        .map_err(|(err, _)| err)?;
    let mut roster = StoreRosterSnapshot {
        schema: STORE_ROSTER_SCHEMA_V1,
        tenant_id: TENANT_ID,
        roster_seq: 1,
        issued_at_micros: BASE_UNIX_US,
        store_tier: StoreRiskTier::Standard,
        owner_keys: vec![
            RosterOwnerKey {
                key_id: [0x01; UUID_LEN],
                ed25519_pub: owner_pub,
                status: RosterOwnerKeyStatus::Active,
            },
            RosterOwnerKey {
                key_id: [0x02; UUID_LEN],
                ed25519_pub: revoked_owner_pub,
                status: RosterOwnerKeyStatus::Revoked,
            },
        ],
        devices: Vec::new(),
        actors: vec![RosterActorEntry {
            actor_id: ActorId::from_bytes(MANAGER_ACTOR_BYTES),
            ed25519_pub: manager_pub,
            status: ActorStatus::Active,
        }],
        certs: Vec::new(),
        revoked_cert_ids: BTreeSet::new(),
        server_roster_sig: None,
    };
    let roster_preimage = roster.signature_preimage()?;
    roster.server_roster_sig = Some(server_sk.sign(&roster_preimage).to_bytes());
    engine
        .dispatch_local(Intent::LoadStoreRoster {
            snapshot: roster,
            trusted_server_roster_pub: Some(server_pub),
        })
        .map_err(|(err, _)| err)?;
    let _ = engine.lock_shift_change();

    // Revoked RosterOwnerKey must fail closed.
    let (revoked_owner_cert, revoked_owner_sig) = sign_capability_cert(
        MANAGER_ACTOR_BYTES,
        &[OWNER_HPP_CAPABILITY_ACTION],
        BASE_UNIX_US - DAY_US,
        BASE_UNIX_US + 5 * DAY_US,
        REVOKED_OWNER_SEED,
    )?;
    let bad_owner_key =
        engine.dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(MANAGER_ACTOR_BYTES),
            pin: test_pin(),
            cert_validity: validity,
            proof: OwnerSessionProof::OwnerSignedDelegation {
                cert_cbor: revoked_owner_cert,
                owner_sig_ed25519: revoked_owner_sig,
                owner_pub: revoked_owner_pub,
                required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }));
    assert!(matches!(
        bad_owner_key,
        Err((ClientEngineError::OwnerRoleRequired, _))
    ));
    assert_eq!(engine.view_state().vault_status, VaultUiStatus::Locked);

    // Valid delegation from Active RosterOwnerKey succeeds.
    let (mgr_cert, mgr_sig) = sign_capability_cert(
        MANAGER_ACTOR_BYTES,
        &[OWNER_HPP_CAPABILITY_ACTION],
        BASE_UNIX_US - DAY_US,
        BASE_UNIX_US + 5 * DAY_US,
        OWNER_SEED,
    )?;
    engine
        .dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(MANAGER_ACTOR_BYTES),
            pin: test_pin(),
            cert_validity: validity,
            proof: OwnerSessionProof::OwnerSignedDelegation {
                cert_cbor: mgr_cert.clone(),
                owner_sig_ed25519: mgr_sig,
                owner_pub,
                required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }))
        .map_err(|(err, _)| err)?;
    assert_eq!(engine.session_role(), Some(SessionRoleKind::Owner));

    let item_1 = ItemId::from_bytes([0xA1; 16]);
    let item_2 = ItemId::from_bytes([0xA2; 16]);
    let cost_items = vec![
        OwnerCostItemView::with_computed_margin(
            item_1,
            Some(123_456),
            Some(150_000),
            0,
            BASE_UNIX_US,
        )?,
        OwnerCostItemView::with_computed_margin(
            item_2,
            Some(88_888),
            Some(80_000),
            77_777,
            BASE_UNIX_US,
        )?,
    ];
    let after_load = engine
        .dispatch_local(Intent::LoadOwnerCostItems {
            items: cost_items.clone(),
        })
        .map_err(|(err, _)| err)?;
    let state_debug = format!("{:?}", after_load.state);
    assert!(!state_debug.contains("123456"));
    assert!(!state_debug.contains("88888"));
    assert!(!state_debug.contains("77777"));

    let owner_session: &Session<Owner> = engine.active_owner_session()?;
    assert_eq!(owner_session.cost_items().len(), 2);
    assert_eq!(
        owner_session
            .item_cost(&item_1)
            .and_then(|r| r.margin_minor),
        Some(26_544)
    );
    assert_eq!(
        owner_session.margin_summary()?,
        OwnerMarginSummary {
            total_items: 2,
            items_with_cost: 2,
            negative_margin_items: 1,
            unit_margin_sum_minor: 17_656,
        }
    );

    // Downgrade to Session<Cashier> via Intent -> fail-closed on both active_owner_session & LoadOwnerCostItems.
    engine
        .dispatch_local(Intent::DowngradeToCashier)
        .map_err(|(err, _)| err)?;
    assert_eq!(engine.session_role(), Some(SessionRoleKind::Cashier));
    assert_eq!(
        engine.active_owner_session().err(),
        Some(ClientEngineError::OwnerRoleRequired)
    );
    let post_downgrade_load = engine.dispatch_local(Intent::LoadOwnerCostItems {
        items: cost_items.clone(),
    });
    assert!(matches!(
        post_downgrade_load,
        Err((ClientEngineError::OwnerRoleRequired, _))
    ));

    // Re-open Owner, load items, then trigger 120s owner idle lock -> fail-closed.
    engine
        .dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(MANAGER_ACTOR_BYTES),
            pin: test_pin(),
            cert_validity: validity,
            proof: OwnerSessionProof::OwnerSignedDelegation {
                cert_cbor: mgr_cert.clone(),
                owner_sig_ed25519: mgr_sig,
                owner_pub,
                required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }))
        .map_err(|(err, _)| err)?;
    engine
        .dispatch_local(Intent::LoadOwnerCostItems {
            items: cost_items.clone(),
        })
        .map_err(|(err, _)| err)?;
    clock.advance_mono(301 * 1_000_000);
    assert_eq!(
        engine.active_owner_session().err(),
        Some(ClientEngineError::SessionLocked(
            SessionLockReason::IdleTimeout
        ))
    );
    let idle_load = engine.dispatch_local(Intent::LoadOwnerCostItems {
        items: cost_items.clone(),
    });
    assert!(matches!(
        idle_load,
        Err((
            ClientEngineError::VaultLocked | ClientEngineError::SessionLocked(_),
            _
        ))
    ));

    // Re-open Owner, then trigger monotonic clock rollback -> fail-closed.
    engine
        .dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(MANAGER_ACTOR_BYTES),
            pin: test_pin(),
            cert_validity: validity,
            proof: OwnerSessionProof::OwnerSignedDelegation {
                cert_cbor: mgr_cert,
                owner_sig_ed25519: mgr_sig,
                owner_pub,
                required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }))
        .map_err(|(err, _)| err)?;
    let before = clock.now_monotonic_micros();
    clock.set_mono(before.saturating_sub(1_000));
    let rollback_load = engine.dispatch_local(Intent::LoadOwnerCostItems { items: cost_items });
    match rollback_load {
        Err((ClientEngineError::SessionLocked(SessionLockReason::ClockRollback), evts)) => {
            assert!(evts.iter().any(|e| matches!(
                e,
                EngineEvent::SessionLocked {
                    reason: SessionLockReason::ClockRollback,
                    ..
                }
            )));
        }
        other => return Err(format!("Seharusnya ClockRollback, dapat {other:?}").into()),
    }
    assert_eq!(
        engine.active_owner_session().err(),
        Some(ClientEngineError::VaultLocked)
    );
    Ok(())
}

// ---- K2-alpha step 4: owner cost snapshot on disk (ADR-0164) ----

const IDLE_PAST_LIMIT_US: u64 = 301 * 1_000_000;

fn unlock_manager_as_owner(
    engine: &mut TestEngine,
    cert: &[u8],
    sig: [u8; 64],
) -> Result<(), Box<dyn std::error::Error>> {
    let owner_pub = SigningKey::from_bytes(&OWNER_SEED)
        .verifying_key()
        .to_bytes();
    let validity = CertValidityWindow::new(BASE_UNIX_US - DAY_US, BASE_UNIX_US + 30 * DAY_US)?;
    engine
        .dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(MANAGER_ACTOR_BYTES),
            pin: test_pin(),
            cert_validity: validity,
            proof: OwnerSessionProof::OwnerSignedDelegation {
                cert_cbor: cert.to_vec(),
                owner_sig_ed25519: sig,
                owner_pub,
                required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }))
        .map_err(|(err, _)| err)?;
    Ok(())
}

fn load_manager_roster(engine: &mut TestEngine) -> Result<(), Box<dyn std::error::Error>> {
    let owner_pub = SigningKey::from_bytes(&OWNER_SEED)
        .verifying_key()
        .to_bytes();
    let manager_pub = SigningKey::from_bytes(&MANAGER_SEED)
        .verifying_key()
        .to_bytes();
    let server_sk = SigningKey::from_bytes(&SERVER_ROSTER_SEED);
    let mut roster = StoreRosterSnapshot {
        schema: STORE_ROSTER_SCHEMA_V1,
        tenant_id: TENANT_ID,
        roster_seq: 1,
        issued_at_micros: BASE_UNIX_US,
        store_tier: StoreRiskTier::Standard,
        owner_keys: vec![RosterOwnerKey {
            key_id: [0x01; UUID_LEN],
            ed25519_pub: owner_pub,
            status: RosterOwnerKeyStatus::Active,
        }],
        devices: Vec::new(),
        actors: vec![RosterActorEntry {
            actor_id: ActorId::from_bytes(MANAGER_ACTOR_BYTES),
            ed25519_pub: manager_pub,
            status: ActorStatus::Active,
        }],
        certs: Vec::new(),
        revoked_cert_ids: BTreeSet::new(),
        server_roster_sig: None,
    };
    let preimage = roster.signature_preimage()?;
    roster.server_roster_sig = Some(server_sk.sign(&preimage).to_bytes());
    engine
        .dispatch_local(Intent::LoadStoreRoster {
            snapshot: roster,
            trusted_server_roster_pub: Some(server_sk.verifying_key().to_bytes()),
        })
        .map_err(|(err, _)| err)?;
    Ok(())
}

/// Engine with an open owner session, plus the delegation cert and signature to reopen it.
type OwnerEngineParts = (TestEngine, Vec<u8>, [u8; 64]);

fn open_owner_engine(
    dir: &TempDirGuard,
    clock: ControlledClock,
) -> Result<OwnerEngineParts, Box<dyn std::error::Error>> {
    let mut engine = open_manager_v2_engine(dir, clock)?;
    let validity = CertValidityWindow::new(BASE_UNIX_US - DAY_US, BASE_UNIX_US + 30 * DAY_US)?;
    engine
        .dispatch_local(Intent::UnlockVaultV2(UnlockVaultV2Request {
            actor_id: V2ActorId(CASHIER_ACTOR_BYTES),
            pin: Zeroizing::new(b"112233".to_vec()),
            cert_validity: validity,
        }))
        .map_err(|(err, _)| err)?;
    load_manager_roster(&mut engine)?;
    let _ = engine.lock_shift_change();
    let (cert, sig) = sign_capability_cert(
        MANAGER_ACTOR_BYTES,
        &[OWNER_HPP_CAPABILITY_ACTION],
        BASE_UNIX_US - DAY_US,
        BASE_UNIX_US + 5 * DAY_US,
        OWNER_SEED,
    )?;
    unlock_manager_as_owner(&mut engine, &cert, sig)?;
    Ok((engine, cert, sig))
}

#[test]
fn k2a_cashier_is_denied_owner_snapshot_and_catalog_snapshot_is_readable(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("k2a_cashier")?;
    let clock = ControlledClock::new(1_000, BASE_UNIX_US);
    let mut engine = open_provisioned_engine(&dir, clock)?;
    let validity = CertValidityWindow::new(BASE_UNIX_US - DAY_US, BASE_UNIX_US + 30 * DAY_US)?;
    engine
        .dispatch_local(Intent::UnlockVaultV2(UnlockVaultV2Request {
            actor_id: V2ActorId(CASHIER_ACTOR_BYTES),
            pin: Zeroizing::new(b"112233".to_vec()),
            cert_validity: validity,
        }))
        .map_err(|(err, _)| err)?;
    assert_eq!(
        engine.read_owner_cost_snapshot().err(),
        Some(ClientEngineError::OwnerRoleRequired)
    );

    engine
        .dispatch_local(Intent::LoadCatalogSnapshot {
            snapshot: Vec::new(),
            quarantined_ids: BTreeSet::new(),
        })
        .map_err(|(err, _)| err)?;
    let blob = engine
        .read_catalog_snapshot()?
        .ok_or("catalog blob must exist after a rebuild")?;
    assert_eq!(blob.view()?.items.len(), 0);
    Ok(())
}

#[test]
fn k2a_owner_snapshot_roundtrip_persists_after_downgrade_and_locks_on_idle(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("k2a_owner")?;
    let clock = ControlledClock::new(10_000, BASE_UNIX_US);
    let (mut engine, cert, sig) = open_owner_engine(&dir, clock.clone())?;
    assert!(engine.read_owner_cost_snapshot()?.is_none());

    // Items are given out of order: the blob must be sorted by item_id.
    let items = vec![
        OwnerCostItemView::with_computed_margin(
            ItemId::from_bytes([0xA2; 16]),
            Some(88_888),
            Some(80_000),
            77_777,
            BASE_UNIX_US,
        )?,
        OwnerCostItemView::with_computed_margin(
            ItemId::from_bytes([0xA1; 16]),
            Some(123_456),
            Some(150_000),
            0,
            BASE_UNIX_US,
        )?,
    ];
    engine
        .dispatch_local(Intent::LoadOwnerCostItems { items })
        .map_err(|(err, _)| err)?;

    let blob = engine
        .read_owner_cost_snapshot()?
        .ok_or("owner blob must exist after LoadOwnerCostItems")?;
    let mut rows = blob.view()?.items.iter();
    let first = rows.next().ok_or("row 1 missing")?;
    let second = rows.next().ok_or("row 2 missing")?;
    assert!(rows.next().is_none());
    assert_eq!(first.item_id, [0xA1; 16]);
    assert_eq!(
        first.cost_price_minor.as_ref().map(|v| v.to_native()),
        Some(123_456)
    );
    assert_eq!(
        first.margin_minor.as_ref().map(|v| v.to_native()),
        Some(26_544)
    );
    assert_eq!(first.cost_hlc_us.to_native(), BASE_UNIX_US);
    assert_eq!(second.item_id, [0xA2; 16]);
    assert_eq!(second.payout_minor.to_native(), 77_777);
    assert_eq!(
        second.margin_minor.as_ref().map(|v| v.to_native()),
        Some(-8_888)
    );

    // Downgrade: reading is refused, but the blob stays on disk (ADR-0164 decision).
    engine
        .dispatch_local(Intent::DowngradeToCashier)
        .map_err(|(err, _)| err)?;
    assert_eq!(
        engine.read_owner_cost_snapshot().err(),
        Some(ClientEngineError::OwnerRoleRequired)
    );

    // Re-open Owner: blob is still there, RAM is NOT auto-hydrated.
    unlock_manager_as_owner(&mut engine, &cert, sig)?;
    assert_eq!(engine.active_owner_session()?.cost_items().len(), 0);
    let kept = engine
        .read_owner_cost_snapshot()?
        .ok_or("owner blob must survive downgrade")?;
    assert_eq!(kept.view()?.items.len(), 2);

    clock.advance_mono(IDLE_PAST_LIMIT_US);
    assert!(matches!(
        engine.read_owner_cost_snapshot(),
        Err(ClientEngineError::SessionLocked(_) | ClientEngineError::VaultLocked)
    ));
    Ok(())
}
