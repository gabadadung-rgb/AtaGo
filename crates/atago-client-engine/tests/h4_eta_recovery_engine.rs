//! Integration tests for `H4-eta1` vault recovery engine wiring (`RFC vault-recovery-v1`).
//!
//! Uses real SQLCipher (`vault.db` + `owner_vault.db`) created and populated through
//! `ClientEngineCore` and real disk stores (`vault_recovery.bin`, `vault_wipe_state.bin`,
//! `vault_keyring_v2.bin`, `pin_state.bin`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use atago_client_engine::{
    build_sync_overdue_alert, evaluate_sync_overdue_status, open_recovery_drain_session,
    reset_owner_pin_with_cross_check, ClientEngineCore, ClientEngineError, EnabledCapabilities,
    EngineEvent, EngineRuntimeConfig, EnrollCashierV2Request, EnrollOwnerV2Request, Intent,
    OpenDrainSessionRequest, OperationalAlertKind, OwnerSessionProof, RecoveryActionKind,
    RecoveryDrainState, RecoveryResetRequest, SessionLockReason, SyncOverdueSeverity, TimeSource,
    UnlockOwnerVaultV2Request, UnlockVaultV2Request, VaultUiStatus,
};
use atago_core::argon2id::KdfParams;
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::{CertValidityWindow, OfflinePolicy};
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_SEED_LEN, KDF_SECRET_LEN,
    KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID,
    MIN_OFFLINE_NORMAL_AGE_MICROS, VAULT_DEK_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::DeviceId;
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::signer::SoftwareEd25519DeviceSigner;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform, VaultTierPolicy,
};
use atago_core::vault_v2::error::{ClockError, VaultV2Error};
use atago_core::vault_v2::pin_policy::RequestedPinPolicy;
use atago_core::vault_v2::ports::{MonotonicClockPort, WipeStateStorePort};
use atago_core::vault_v2::recovery_ops::{register_recovery_bundle, RegisterRecoveryRequest};
use atago_core::vault_v2::types::{
    ActorId as V2ActorId, DeviceId as V2DeviceId, TenantId as V2TenantId,
};
use atago_core::vault_v2::vault_recovery::{RecoveryBundle, VAULT_RECOVERY_FILE_NAME};
use atago_core::vault_v2::wipe_state::{decode_wipe_state, WipeState};
use atago_vault_sql::owner_vault::OWNER_VAULT_DB_FILENAME;
use atago_vault_sql::vault_recovery_sql::SyncOverdueScan;
use atago_vault_store::vault_recovery_store::{FileRecoveryStore, FileWipeStateStore};
use atago_vault_store::vault_v2_store::{
    FileKeyringV2Store, FilePinStateStoreV2, KEYRING_V2_FILE_NAME,
};
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

const TENANT_ID: [u8; 16] = [0x22; 16];
const DEVICE_BYTES: [u8; 16] = [0x11; 16];
const OWNER_ACTOR_BYTES: [u8; 16] = [0xAA; 16];
const CASHIER_ACTOR_BYTES: [u8; 16] = [0xBB; 16];
const OWNER_SEED: [u8; 32] = [0x77; 32];
const CASHIER_SEED: [u8; 32] = [0x88; 32];
const DEVICE_SECRET: [u8; KDF_SECRET_LEN] = [0x55; KDF_SECRET_LEN];
const RECOVERY_SECRET: [u8; 32] = [0x44; 32];
const RECOVERY_NONCE: [u8; 24] = [0x33; 24];
const ALT_DEK_OWNER: [u8; VAULT_DEK_LEN] = [0x92; VAULT_DEK_LEN];
const ALT_DEK_MAIN: [u8; VAULT_DEK_LEN] = [0x91; VAULT_DEK_LEN];

type TestResult = Result<(), Box<dyn std::error::Error>>;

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

fn owner_pub() -> [u8; 32] {
    SigningKey::from_bytes(&OWNER_SEED)
        .verifying_key()
        .to_bytes()
}

fn cert_window() -> Result<CertValidityWindow, DomainError> {
    CertValidityWindow::new(1_600_000_000_000_000, 1_800_000_000_000_000)
}

fn owner_proof(actor_id: [u8; 16]) -> OwnerSessionProof {
    let action = atago_client_engine::OWNER_HPP_CAPABILITY_ACTION;
    let cert_val = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&TENANT_ID)),
        (KEY_ACTOR_ID, CborValue::Bytes(&actor_id)),
        (KEY_ACTIONS, CborValue::TextList(vec![action])),
        (KEY_NOT_BEFORE, CborValue::Uint(1_600_000_000_000_000)),
        (KEY_NOT_AFTER, CborValue::Uint(1_800_000_000_000_000)),
    ]);
    let cert_cbor = encode(&cert_val).unwrap_or_default();
    let mut msg = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_cbor.len());
    msg.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    msg.extend_from_slice(&cert_cbor);
    let sig = SigningKey::from_bytes(&OWNER_SEED).sign(&msg).to_bytes();
    OwnerSessionProof::DirectOwnerKey {
        cert_cbor,
        owner_sig_ed25519: sig,
        required_action: action.to_owned(),
    }
}

fn make_engine(
    dir: &Path,
    mono_ms: Arc<AtomicU64>,
    offline_policy: OfflinePolicy,
) -> Result<
    ClientEngineCore<TestSecret, HwSecurity, SoftwareEd25519DeviceSigner, DetEntropy, FakeTime>,
    ClientEngineError,
> {
    let device_id = DeviceId::from_bytes(DEVICE_BYTES);
    let cfg = EngineRuntimeConfig::new(
        "Warung H4 Eta",
        device_id,
        TENANT_ID,
        dir.join("pin_state.bin"),
        dir.join("dek_blob.bin"),
        dir.join("vault.db"),
    )
    .with_trusted_owner_pub(owner_pub())
    .with_location_id([0x33; 16])
    .with_capabilities(EnabledCapabilities::default())
    .with_offline_policy(offline_policy);
    let core = ClientEngineCore::open(
        cfg,
        TestSecret(DEVICE_SECRET),
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x66; ED25519_SEED_LEN])),
        DetEntropy(9),
        FakeTime {
            mono_us: Arc::new(AtomicU64::new(10_000_000)),
            unix_us: 1_700_000_000_000_000,
        },
    )?;
    Ok(core
        .with_monotonic_clock(Arc::new(FakeMonoClock(mono_ms)))
        .with_vault_v2_expected_kdf(fast_kdf()))
}

fn register_recovery_with_keys(
    dir: &Path,
    dek_main: [u8; VAULT_DEK_LEN],
    dek_owner: [u8; VAULT_DEK_LEN],
) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let mut rec_store = FileRecoveryStore::new(dir);
    let bundle = RecoveryBundle::new(dek_main, dek_owner, OWNER_SEED)?;
    let codes = register_recovery_bundle(
        &RegisterRecoveryRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: V2TenantId(TENANT_ID),
            device_id: V2DeviceId(DEVICE_BYTES),
            owner_actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            bundle: &bundle,
            recovery_secret: &RECOVERY_SECRET,
            nonce: &RECOVERY_NONCE,
        },
        &mut rec_store,
    )?;
    Ok(codes.code56)
}

fn unwrap_dispatch(
    res: Result<
        atago_client_engine::engine_core::DispatchOutput,
        (ClientEngineError, Vec<EngineEvent>),
    >,
) -> Result<atago_client_engine::engine_core::DispatchOutput, Box<dyn std::error::Error>> {
    res.map_err(|(err, _)| Box::new(err) as Box<dyn std::error::Error>)
}

fn get_recovery_code_from_enrolled(
    dir: &Path,
) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let kr_store = FileKeyringV2Store::new(dir);
    let mut dst = Zeroizing::new([0u8; 96]);
    let secret = TestSecret(DEVICE_SECRET).device_secret()?;
    let raw = atago_core::vault_v2::ports::KeyringV2StorePort::load_bytes(&kr_store)
        .map_err(|e| format!("{e:?}"))?
        .ok_or("missing keyring")?;
    let kr = atago_core::vault_v2::keyring_codec::decode_keyring(&raw, &secret)?;
    let slot = kr
        .slots
        .iter()
        .find(|s| s.actor_id == V2ActorId(OWNER_ACTOR_BYTES))
        .ok_or("missing owner slot")?;
    let aad = atago_core::vault_v2::aad::build_slot_aad(
        V2TenantId(TENANT_ID),
        V2DeviceId(DEVICE_BYTES),
        slot.actor_id,
        slot.role,
    );
    let ok = atago_core::vault_v2::kek::open_bundle_into(
        &atago_core::vault_v2::kek::OpenBundleRequest {
            pin: b"123456",
            device_secret: &secret,
            salt: &slot.salt,
            nonce: &slot.nonce,
            params: slot.kdf_params,
            aad: &aad,
            wrapped: &slot.wrapped_bundle,
        },
        &mut *dst,
    )?;
    if !ok {
        return Err("failed to open owner slot".into());
    }
    let mut dek_main = [0u8; VAULT_DEK_LEN];
    let mut dek_owner = [0u8; VAULT_DEK_LEN];
    dek_main.copy_from_slice(&dst[0..32]);
    dek_owner.copy_from_slice(&dst[64..96]);
    register_recovery_with_keys(dir, dek_main, dek_owner)
}

#[test]
fn recovery_wipe_preserves_files_and_sets_recovery_drain_only() -> TestResult {
    let dir = TempDir::new("h4_eta_recovery_wipe");
    let mono = Arc::new(AtomicU64::new(1_000));
    let mut engine = make_engine(&dir.0, Arc::clone(&mono), OfflinePolicy::default())?;
    let _ = unwrap_dispatch(
        engine.dispatch_local(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
            owner_actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            owner_pin: Zeroizing::new(b"123456".to_vec()),
            owner_ed25519_seed: Zeroizing::new(OWNER_SEED),
            kdf_params: fast_kdf(),
            tier_policy: VaultTierPolicy::Standard,
            requested_policy: RequestedPinPolicy::BackoffOnly,
        })),
    )?;
    // First unlock creates vault.db + owner_vault.db with matching DEKs.
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::UnlockOwnerVaultV2(
        UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: Zeroizing::new(b"123456".to_vec()),
            cert_validity: cert_window()?,
            proof: owner_proof(OWNER_ACTOR_BYTES),
        },
    )))?;
    let _ = engine.dispatch_local(Intent::LockShiftChange);
    let code56 = get_recovery_code_from_enrolled(&dir.0)?;
    drop(engine);

    let rec_store = FileRecoveryStore::new(&dir.0);
    let wipe_policy = atago_core::vault_v2::pin_policy::resolve_policy(
        VaultTierPolicy::Standard,
        RequestedPinPolicy::WipeAfter(10),
        &rec_store,
    )?;
    let mut engine = make_engine(&dir.0, Arc::clone(&mono), OfflinePolicy::default())?
        .with_vault_v2_policy(wipe_policy);

    let mut saw_recovery_wipe = false;
    let mut wipe_event_reason = None;
    for _ in 0..12 {
        mono.fetch_add(86_400_000, Ordering::Relaxed);
        let res = engine.dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: Zeroizing::new(b"999999".to_vec()),
            cert_validity: cert_window()?,
            proof: owner_proof(OWNER_ACTOR_BYTES),
        }));
        if let Err((ClientEngineError::PinWipeRequired, events)) = res {
            saw_recovery_wipe = true;
            wipe_event_reason = events.into_iter().find_map(|e| match e {
                EngineEvent::SessionLocked { reason, .. } => Some(reason),
                _ => None,
            });
            break;
        }
    }
    assert!(saw_recovery_wipe);
    assert_eq!(wipe_event_reason, Some(SessionLockReason::RecoveryWipe));
    assert!(dir.0.join("vault.db").is_file());
    assert!(dir.0.join(OWNER_VAULT_DB_FILENAME).is_file());
    assert!(dir.0.join(VAULT_RECOVERY_FILE_NAME).is_file());
    assert!(!dir.0.join(KEYRING_V2_FILE_NAME).exists());

    let ws_store = FileWipeStateStore::new(&dir.0);
    let raw_agws = ws_store
        .load_bytes()
        .map_err(|e| format!("{e:?}"))?
        .ok_or("missing AGWS")?;
    let rec = decode_wipe_state(
        &raw_agws,
        &DEVICE_SECRET,
        V2TenantId(TENANT_ID),
        V2DeviceId(DEVICE_BYTES),
    )?;
    assert_eq!(rec.state, WipeState::RecoveryDrainOnly);

    let out = engine.dispatch_local(Intent::CheckIdleTimer);
    let state = match out {
        Ok(d) => d.state,
        Err((_, evs)) => match evs.into_iter().next() {
            Some(EngineEvent::SessionLocked { state, .. }) => state,
            _ => return Err("unexpected empty event".into()),
        },
    };
    assert_eq!(state.vault_status, VaultUiStatus::RecoveryDrainOnly);
    assert_eq!(state.lock_reason, Some(SessionLockReason::RecoveryWipe));

    // Open RecoveryDrainOnly -> purge runs before reading queue -> empty outbox transitions
    // permanently to ReEnrollRequired (D11).
    let rec_store = FileRecoveryStore::new(&dir.0);
    let mut ws_store = FileWipeStateStore::new(&dir.0);
    let drain = open_recovery_drain_session(
        &OpenDrainSessionRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: TENANT_ID,
            device_id: DEVICE_BYTES,
            recovery_code: &code56,
            vault_db_path: &dir.0.join("vault.db"),
            owner_db_path: &dir.0.join(OWNER_VAULT_DB_FILENAME),
        },
        Some(&TestSecret(DEVICE_SECRET)),
        &rec_store,
        &mut ws_store,
    )?;
    assert_eq!(drain.state(), RecoveryDrainState::ReEnrollRequired);
    assert_eq!(drain.ui_status(), VaultUiStatus::ReEnrollRequired);
    assert!(!drain.has_mldsa65_seed_blob()?);
    assert!(matches!(
        drain.ensure_signing_allowed(),
        Err(ClientEngineError::VaultV2(VaultV2Error::ReEnrollRequired))
    ));
    assert!(drain.ensure_reset_allowed().is_err());

    let reopen_err = open_recovery_drain_session(
        &OpenDrainSessionRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: TENANT_ID,
            device_id: DEVICE_BYTES,
            recovery_code: &code56,
            vault_db_path: &dir.0.join("vault.db"),
            owner_db_path: &dir.0.join(OWNER_VAULT_DB_FILENAME),
        },
        Some(&TestSecret(DEVICE_SECRET)),
        &rec_store,
        &mut ws_store,
    );
    assert!(matches!(
        reopen_err,
        Err(ClientEngineError::VaultV2(VaultV2Error::ReEnrollRequired))
    ));
    Ok(())
}

#[test]
fn os_keystore_reset_enters_drain_without_device_secret() -> TestResult {
    let dir = TempDir::new("h4_eta_os_reset");
    let mono = Arc::new(AtomicU64::new(1_000));
    let mut engine = make_engine(&dir.0, Arc::clone(&mono), OfflinePolicy::default())?;
    let _ = unwrap_dispatch(
        engine.dispatch_local(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
            owner_actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            owner_pin: Zeroizing::new(b"123456".to_vec()),
            owner_ed25519_seed: Zeroizing::new(OWNER_SEED),
            kdf_params: fast_kdf(),
            tier_policy: VaultTierPolicy::Standard,
            requested_policy: RequestedPinPolicy::BackoffOnly,
        })),
    )?;
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::UnlockOwnerVaultV2(
        UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: Zeroizing::new(b"123456".to_vec()),
            cert_validity: cert_window()?,
            proof: owner_proof(OWNER_ACTOR_BYTES),
        },
    )))?;
    let _ = engine.dispatch_local(Intent::LockShiftChange);
    let code56 = get_recovery_code_from_enrolled(&dir.0)?;

    let rec_store = FileRecoveryStore::new(&dir.0);
    let mut ws_store = FileWipeStateStore::new(&dir.0);
    let drain = open_recovery_drain_session::<TestSecret>(
        &OpenDrainSessionRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: TENANT_ID,
            device_id: DEVICE_BYTES,
            recovery_code: &code56,
            vault_db_path: &dir.0.join("vault.db"),
            owner_db_path: &dir.0.join(OWNER_VAULT_DB_FILENAME),
        },
        None,
        &rec_store,
        &mut ws_store,
    )?;
    assert!(!drain.has_mldsa65_seed_blob()?);
    assert!(drain.ensure_signing_allowed().is_err());
    assert_eq!(drain.state(), RecoveryDrainState::ReEnrollRequired);
    Ok(())
}

#[test]
fn reset_owner_pin_with_recovery_keeps_cashier_pin_working() -> TestResult {
    let dir = TempDir::new("h4_eta_reset_pin");
    let mono = Arc::new(AtomicU64::new(1_000));
    let mut engine = make_engine(&dir.0, Arc::clone(&mono), OfflinePolicy::default())?;
    let _ = unwrap_dispatch(
        engine.dispatch_local(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
            owner_actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            owner_pin: Zeroizing::new(b"123456".to_vec()),
            owner_ed25519_seed: Zeroizing::new(OWNER_SEED),
            kdf_params: fast_kdf(),
            tier_policy: VaultTierPolicy::Standard,
            requested_policy: RequestedPinPolicy::BackoffOnly,
        })),
    )?;
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::UnlockOwnerVaultV2(
        UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: Zeroizing::new(b"123456".to_vec()),
            cert_validity: cert_window()?,
            proof: owner_proof(OWNER_ACTOR_BYTES),
        },
    )))?;
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::EnrollCashierV2(
        EnrollCashierV2Request {
            cashier_actor_id: V2ActorId(CASHIER_ACTOR_BYTES),
            cashier_pin: Zeroizing::new(b"654321".to_vec()),
            cashier_ed25519_seed: Zeroizing::new(CASHIER_SEED),
            kdf_params: fast_kdf(),
        },
    )))?;
    let _ = engine.dispatch_local(Intent::LockShiftChange);
    let code56 = get_recovery_code_from_enrolled(&dir.0)?;

    let mut kr = FileKeyringV2Store::new(&dir.0);
    let mut ps = FilePinStateStoreV2::new(&dir.0);
    let rec = FileRecoveryStore::new(&dir.0);
    let ws = FileWipeStateStore::new(&dir.0);
    reset_owner_pin_with_cross_check(
        &RecoveryResetRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: TENANT_ID,
            device_id: DEVICE_BYTES,
            recovery_code: &code56,
            new_owner_pin: Zeroizing::new(b"246810".to_vec()),
            new_salt: [0x21; 16],
            new_nonce: [0x31; 24],
            vault_db_path: &dir.0.join("vault.db"),
            owner_db_path: &dir.0.join(OWNER_VAULT_DB_FILENAME),
        },
        &TestSecret(DEVICE_SECRET),
        &mut kr,
        &mut ps,
        &rec,
        &ws,
    )?;

    let owner_ok = engine.dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
        actor_id: V2ActorId(OWNER_ACTOR_BYTES),
        pin: Zeroizing::new(b"246810".to_vec()),
        cert_validity: cert_window()?,
        proof: owner_proof(OWNER_ACTOR_BYTES),
    }));
    assert!(owner_ok.is_ok());

    let _ = engine.dispatch_local(Intent::LockShiftChange);
    let cashier_ok = engine.dispatch_local(Intent::UnlockVaultV2(UnlockVaultV2Request {
        actor_id: V2ActorId(CASHIER_ACTOR_BYTES),
        pin: Zeroizing::new(b"654321".to_vec()),
        cert_validity: cert_window()?,
    }));
    assert!(cashier_ok.is_ok());
    Ok(())
}

#[test]
fn sync_overdue_thresholds_and_indonesian_copy_match_rfc_7_4() {
    let policy = OfflinePolicy::default();
    let strict_w = u64::try_from(MIN_OFFLINE_NORMAL_AGE_MICROS).unwrap_or(0);
    let offline_w = u64::try_from(policy.max_normal_age_micros()).unwrap_or(0);

    let below = SyncOverdueScan {
        oldest_strict_lww_age_us: Some(strict_w * 49 / 100),
        oldest_offline_pos_age_us: Some(offline_w * 49 / 100),
        now_us: 100,
        scanned_rows: 2,
    };
    assert_eq!(evaluate_sync_overdue_status(below, policy), None);

    let Some(w) = evaluate_sync_overdue_status(
        SyncOverdueScan {
            oldest_strict_lww_age_us: Some(strict_w * 50 / 100),
            oldest_offline_pos_age_us: None,
            now_us: 100,
            scanned_rows: 1,
        },
        policy,
    ) else {
        panic!("expected Warning");
    };
    assert_eq!(w.severity, SyncOverdueSeverity::Warning);
    assert!(!w.notify_owner_recommended);
    let w_alert = build_sync_overdue_alert(w);
    assert_eq!(w_alert.kind, OperationalAlertKind::SyncOverdue);
    assert_eq!(w_alert.action, RecoveryActionKind::SyncNow);
    assert_eq!(w_alert.title, "Sinkronisasi disarankan");
    assert_eq!(
        w_alert.message,
        "Sebagian catatan belum terkirim. Sambungkan internet atau sinkronkan lewat LAN saat sempat."
    );

    let Some(u) = evaluate_sync_overdue_status(
        SyncOverdueScan {
            oldest_strict_lww_age_us: None,
            oldest_offline_pos_age_us: Some(offline_w * 80 / 100),
            now_us: 100,
            scanned_rows: 1,
        },
        policy,
    ) else {
        panic!("expected Urgent");
    };
    assert_eq!(u.severity, SyncOverdueSeverity::Urgent);
    assert!(u.notify_owner_recommended);
    let u_alert = build_sync_overdue_alert(u);
    assert_eq!(u_alert.title, "Sinkronisasi segera diperlukan");
    assert_eq!(
        u_alert.message,
        "Catatan transaksi mendekati batas waktu tunggu. Mohon sambungkan internet atau beri tahu pemilik toko."
    );

    let Some(o) = evaluate_sync_overdue_status(
        SyncOverdueScan {
            oldest_strict_lww_age_us: Some(strict_w),
            oldest_offline_pos_age_us: Some(offline_w),
            now_us: 100,
            scanned_rows: 2,
        },
        policy,
    ) else {
        panic!("expected Overdue");
    };
    assert_eq!(o.severity, SyncOverdueSeverity::Overdue);
    assert!(o.notify_owner_recommended);
    let o_alert = build_sync_overdue_alert(o);
    assert_eq!(o_alert.title, "Batas waktu sinkronisasi terlewati");
    assert_eq!(
        o_alert.message,
        "Catatan tidak hilang dan tetap tersimpan. Saat terkirim nanti, catatan akan menunggu peninjauan pemilik toko."
    );
}

#[test]
fn high_value_rejects_recovery_registration_and_presence() -> TestResult {
    let dir = TempDir::new("h4_eta_high_value");
    let mut rec_store = FileRecoveryStore::new(&dir.0);
    let bundle = RecoveryBundle::new(ALT_DEK_MAIN, ALT_DEK_OWNER, OWNER_SEED)?;
    let reg_err = register_recovery_bundle(
        &RegisterRecoveryRequest {
            tier: VaultTierPolicy::HighValue,
            tenant_id: V2TenantId(TENANT_ID),
            device_id: V2DeviceId(DEVICE_BYTES),
            owner_actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            bundle: &bundle,
            recovery_secret: &RECOVERY_SECRET,
            nonce: &RECOVERY_NONCE,
        },
        &mut rec_store,
    );
    assert!(matches!(
        reg_err,
        Err(VaultV2Error::PolicyNotAllowedForTier)
    ));

    let _ = register_recovery_with_keys(&dir.0, ALT_DEK_MAIN, ALT_DEK_OWNER)?;
    let mono = Arc::new(AtomicU64::new(1_000));
    let mut engine = make_engine(&dir.0, Arc::clone(&mono), OfflinePolicy::default())?;
    let _ = unwrap_dispatch(
        engine.dispatch_local(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
            owner_actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            owner_pin: Zeroizing::new(b"123456".to_vec()),
            owner_ed25519_seed: Zeroizing::new(OWNER_SEED),
            kdf_params: fast_kdf(),
            tier_policy: VaultTierPolicy::HighValue,
            requested_policy: RequestedPinPolicy::WipeAfter(5),
        })),
    )?;
    let res = engine.dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
        actor_id: V2ActorId(OWNER_ACTOR_BYTES),
        pin: Zeroizing::new(b"123456".to_vec()),
        cert_validity: cert_window()?,
        proof: owner_proof(OWNER_ACTOR_BYTES),
    }));
    assert!(matches!(
        res,
        Err((
            ClientEngineError::VaultV2(VaultV2Error::PolicyNotAllowedForTier),
            _
        ))
    ));
    Ok(())
}

fn make_engine_at_time(
    dir: &Path,
    mono_ms: Arc<AtomicU64>,
    unix_us: i64,
    offline_policy: OfflinePolicy,
) -> Result<
    ClientEngineCore<TestSecret, HwSecurity, SoftwareEd25519DeviceSigner, DetEntropy, FakeTime>,
    ClientEngineError,
> {
    let device_id = DeviceId::from_bytes(DEVICE_BYTES);
    let cfg = EngineRuntimeConfig::new(
        "Warung H4 Eta",
        device_id,
        TENANT_ID,
        dir.join("pin_state.bin"),
        dir.join("dek_blob.bin"),
        dir.join("vault.db"),
    )
    .with_trusted_owner_pub(owner_pub())
    .with_location_id([0x33; 16])
    .with_capabilities(EnabledCapabilities::default())
    .with_offline_policy(offline_policy);
    let core = ClientEngineCore::open(
        cfg,
        TestSecret(DEVICE_SECRET),
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new([0x66; ED25519_SEED_LEN])),
        DetEntropy(9),
        FakeTime {
            mono_us: Arc::new(AtomicU64::new(10_000_000)),
            unix_us,
        },
    )?;
    Ok(core
        .with_monotonic_clock(Arc::new(FakeMonoClock(mono_ms)))
        .with_vault_v2_expected_kdf(fast_kdf()))
}

#[test]
fn reset_owner_pin_fails_closed_on_drain_and_corrupt_agws() -> TestResult {
    let dir = TempDir::new("h4_eta_reset_agws_guard");
    let mono = Arc::new(AtomicU64::new(1_000));
    let mut engine = make_engine(&dir.0, Arc::clone(&mono), OfflinePolicy::default())?;
    let _ = unwrap_dispatch(
        engine.dispatch_local(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
            owner_actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            owner_pin: Zeroizing::new(b"123456".to_vec()),
            owner_ed25519_seed: Zeroizing::new(OWNER_SEED),
            kdf_params: fast_kdf(),
            tier_policy: VaultTierPolicy::Standard,
            requested_policy: RequestedPinPolicy::BackoffOnly,
        })),
    )?;
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::UnlockOwnerVaultV2(
        UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: Zeroizing::new(b"123456".to_vec()),
            cert_validity: cert_window()?,
            proof: owner_proof(OWNER_ACTOR_BYTES),
        },
    )))?;
    let _ = engine.dispatch_local(Intent::LockShiftChange);
    let code56 = get_recovery_code_from_enrolled(&dir.0)?;

    let mut ws = FileWipeStateStore::new(&dir.0);
    ws.persist_record(
        &atago_core::vault_v2::wipe_state::WipeStateRecord {
            tenant_id: V2TenantId(TENANT_ID),
            device_id: V2DeviceId(DEVICE_BYTES),
            state: WipeState::RecoveryDrainOnly,
        },
        &DEVICE_SECRET,
    )
    .map_err(|e| format!("{e:?}"))?;

    let mut kr = FileKeyringV2Store::new(&dir.0);
    let mut ps = FilePinStateStoreV2::new(&dir.0);
    let rec = FileRecoveryStore::new(&dir.0);
    let req = RecoveryResetRequest {
        tier: VaultTierPolicy::Standard,
        tenant_id: TENANT_ID,
        device_id: DEVICE_BYTES,
        recovery_code: &code56,
        new_owner_pin: Zeroizing::new(b"246810".to_vec()),
        new_salt: [0x21; 16],
        new_nonce: [0x31; 24],
        vault_db_path: &dir.0.join("vault.db"),
        owner_db_path: &dir.0.join(OWNER_VAULT_DB_FILENAME),
    };
    let err_drain = reset_owner_pin_with_cross_check(
        &req,
        &TestSecret(DEVICE_SECRET),
        &mut kr,
        &mut ps,
        &rec,
        &ws,
    );
    assert!(matches!(
        err_drain,
        Err(ClientEngineError::VaultV2(
            VaultV2Error::WipeStateBlocksReset
        ))
    ));

    // Corrupt AGWS: reset still fails closed, UI is RecoveryDrainOnly with recovery file
    // and WipedLocked without recovery file (§5.4).
    fs::write(ws.path(), [0xFFu8; 71])?;
    let err_corrupt = reset_owner_pin_with_cross_check(
        &req,
        &TestSecret(DEVICE_SECRET),
        &mut kr,
        &mut ps,
        &rec,
        &ws,
    );
    assert!(matches!(
        err_corrupt,
        Err(ClientEngineError::VaultV2(
            VaultV2Error::WipeStateBlocksReset
        ))
    ));
    let state_with_rec = unwrap_dispatch(engine.dispatch_local(Intent::CheckIdleTimer))?.state;
    assert_eq!(
        state_with_rec.vault_status,
        VaultUiStatus::RecoveryDrainOnly
    );
    fs::remove_file(rec.path())?;
    let state_no_rec = unwrap_dispatch(engine.dispatch_local(Intent::CheckIdleTimer))?.state;
    assert_eq!(state_no_rec.vault_status, VaultUiStatus::WipedLocked);
    Ok(())
}

#[test]
fn staged_drain_purges_risky_saga_and_preserves_pending_outbox() -> TestResult {
    let dir = TempDir::new("h4_eta_staged_drain");
    let mono = Arc::new(AtomicU64::new(1_000));
    let mut engine = make_engine(&dir.0, Arc::clone(&mono), OfflinePolicy::default())?;
    let _ = unwrap_dispatch(
        engine.dispatch_local(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
            owner_actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            owner_pin: Zeroizing::new(b"123456".to_vec()),
            owner_ed25519_seed: Zeroizing::new(OWNER_SEED),
            kdf_params: fast_kdf(),
            tier_policy: VaultTierPolicy::Standard,
            requested_policy: RequestedPinPolicy::BackoffOnly,
        })),
    )?;
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::UnlockOwnerVaultV2(
        UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: Zeroizing::new(b"123456".to_vec()),
            cert_validity: cert_window()?,
            proof: owner_proof(OWNER_ACTOR_BYTES),
        },
    )))?;
    let item_id = atago_core::ids::ItemId::from_bytes([0x01; 16]);
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::UpsertCatalogItem {
        item_id,
        sku: Some("SKU-H4".to_owned()),
        item_name: Some("Beras H4".to_owned()),
        selling_price_minor: Some(25_000),
        is_active: Some(true),
    }))?;
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::AddCartItem {
        item_id,
        qty_scaled: 10_000,
    }))?;
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::ParkActiveCart {
        label: Some("Tahan H4".to_owned()),
    }))?;
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::AddCartItem {
        item_id,
        qty_scaled: 20_000,
    }))?;
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::BeginTenderSaga(Box::new(
        atago_client_engine::BeginTenderSagaRequest {
            saga_id: [0x5A; 16],
            order_label: "Saga H4".to_owned(),
            price_book_code: atago_core::sale_v2::PriceBookCode::WalkIn,
            customer_id: None,
            tax_mode: atago_core::sale_pricing::TaxMode::Exclusive,
            service_charge_bps: 0,
            tax_bps: 0,
            manual_discount_minor: 0,
            rounding_direction: atago_core::sale_pricing::RoundingDirection::None,
            rounding_minor: 0,
            containers: Vec::new(),
            container_sales_minor: 0,
            container_deposit_minor: 0,
        },
    ))))?;
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::CaptureStandaloneEdcLeg {
        amount_minor: 20_000,
        slip: atago_client_engine::StandaloneEdcSlipInput {
            card_kind: atago_client_engine::EcrCardKind::Debit,
            card_network: "GPN".to_owned(),
            approval_code: "APPR42".to_owned(),
            rrn: "123456789012".to_owned(),
            batch_no: Some("0001".to_owned()),
            trace_no: Some("0001".to_owned()),
        },
    }))?;
    let _ = engine.dispatch_local(Intent::LockShiftChange);
    let code56 = get_recovery_code_from_enrolled(&dir.0)?;

    let rec_store = FileRecoveryStore::new(&dir.0);
    let mut ws_store = FileWipeStateStore::new(&dir.0);
    let mut drain = open_recovery_drain_session(
        &OpenDrainSessionRequest {
            tier: VaultTierPolicy::Standard,
            tenant_id: TENANT_ID,
            device_id: DEVICE_BYTES,
            recovery_code: &code56,
            vault_db_path: &dir.0.join("vault.db"),
            owner_db_path: &dir.0.join(OWNER_VAULT_DB_FILENAME),
        },
        Some(&TestSecret(DEVICE_SECRET)),
        &rec_store,
        &mut ws_store,
    )?;
    assert_eq!(drain.state(), RecoveryDrainState::RecoveryDrainOnly);
    assert_eq!(drain.ui_status(), VaultUiStatus::RecoveryDrainOnly);
    assert_eq!(drain.purged_warnings().len(), 1);
    assert_eq!(drain.purged_warnings()[0].captured_external_leg_count, 1);
    assert!(drain.drain_status().pending_count >= 1);
    assert!(!drain.drain_status().is_outbox_drained());
    assert!(!drain.has_mldsa65_seed_blob()?);
    assert!(drain.ensure_signing_allowed().is_err());
    assert_eq!(
        drain.refresh_drain_status(Some(&TestSecret(DEVICE_SECRET)), &mut ws_store)?,
        RecoveryDrainState::RecoveryDrainOnly
    );
    Ok(())
}

#[test]
fn live_sync_overdue_alert_is_non_blocking_for_cashier_sales() -> TestResult {
    let dir = TempDir::new("h4_eta_live_overdue");
    let mono = Arc::new(AtomicU64::new(1_000));
    let t0_us = 1_700_000_000_000_000i64;
    let mut engine =
        make_engine_at_time(&dir.0, Arc::clone(&mono), t0_us, OfflinePolicy::default())?;
    let _ = unwrap_dispatch(
        engine.dispatch_local(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
            owner_actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            owner_pin: Zeroizing::new(b"123456".to_vec()),
            owner_ed25519_seed: Zeroizing::new(OWNER_SEED),
            kdf_params: fast_kdf(),
            tier_policy: VaultTierPolicy::Standard,
            requested_policy: RequestedPinPolicy::BackoffOnly,
        })),
    )?;
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::UnlockOwnerVaultV2(
        UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: Zeroizing::new(b"123456".to_vec()),
            cert_validity: cert_window()?,
            proof: owner_proof(OWNER_ACTOR_BYTES),
        },
    )))?;
    let item_id = atago_core::ids::ItemId::from_bytes([0x02; 16]);
    let _ = unwrap_dispatch(engine.dispatch_local(Intent::UpsertCatalogItem {
        item_id,
        sku: Some("SKU-OVD".to_owned()),
        item_name: Some("Gula Overdue".to_owned()),
        selling_price_minor: Some(15_000),
        is_active: Some(true),
    }))?;
    let _ = engine.dispatch_local(Intent::LockShiftChange);
    drop(engine);

    // Reopen 25 hours later so pending event exceeds both StrictLww (15m) and OfflinePos (24h).
    let t_later_us = t0_us + 25 * 3_600_000_000;
    let mut engine_later = make_engine_at_time(
        &dir.0,
        Arc::clone(&mono),
        t_later_us,
        OfflinePolicy::default(),
    )?;
    let unlocked = unwrap_dispatch(engine_later.dispatch_local(Intent::UnlockOwnerVaultV2(
        UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: Zeroizing::new(b"123456".to_vec()),
            cert_validity: cert_window()?,
            proof: owner_proof(OWNER_ACTOR_BYTES),
        },
    )))?;
    assert!(
        unlocked
            .state
            .operational_alerts
            .iter()
            .any(|a| a.kind == OperationalAlertKind::SyncOverdue),
        "expected SyncOverdue alert; status={:?} pending={} alerts={:?}",
        unlocked.state.vault_status,
        unlocked.state.outbox.pending_count,
        unlocked.state.operational_alerts
    );

    // Cashier sale MUST succeed (non-blocking).
    let _ = unwrap_dispatch(engine_later.dispatch_local(Intent::AddCartItem {
        item_id,
        qty_scaled: 10_000,
    }))?;
    let checkout = unwrap_dispatch(engine_later.dispatch_local(Intent::CheckoutSale {
        cash_received_minor: Some(20_000),
    }))?;
    assert!(checkout.state.last_receipt.is_some());
    Ok(())
}
