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

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::io;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use atago_client_engine::blackbox::{decode_snapshot, BlackboxCode};
use atago_client_engine::blackbox_policy::{
    LOCK_REASON_ARG_CLOCK_ROLLBACK, LOCK_REASON_ARG_PIN_WIPE,
};
use atago_client_engine::blackbox_seal::{
    derive_blackbox_key, BlackboxContext, BLACKBOX_SEALED_BYTES,
};
use atago_client_engine::blackbox_slots::read_latest_slot;
use atago_core::ids::EventId;
use atago_vault_store::io::StoreIo;

use atago_client_engine::{
    ActorCredentials, ClientEngineCore, ClientEngineError, EngineEvent, EngineRuntimeConfig,
    EnrollCashierV2Request, EnrollOwnerV2Request, Intent, MemlockDegradedReason, MemlockStatus,
    OwnerSessionProof, ProvisionVaultRequest, SecretMemoryLocker, SessionLockReason, TimeSource,
    UnlockOwnerVaultV2Request, UnlockVaultRequest, UnlockVaultV2Request, VaultUiStatus,
    OWNER_HPP_CAPABILITY_ACTION,
};
use atago_core::argon2id::KdfParams;
use atago_core::catalog_lww::LwwWatermark;
use atago_core::cbor::{encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, ED25519_SEED_LEN, IDLE_LOCK_TIMEOUT_SECS,
    KDF_SECRET_LEN, KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA,
    KEY_TENANT_ID, MICROS_PER_SEC, UUID_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, ItemId};
use atago_core::ports::{DeviceSecretPort, DeviceSecurityPort, EntropyPort};
use atago_core::pos_m1::QTY_SCALE;
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner};
use atago_core::vault_policy::VaultTierPolicy;
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform,
};
use atago_core::vault_v2::error::ClockError;
use atago_core::vault_v2::pin_policy::RequestedPinPolicy;
use atago_core::vault_v2::ports::MonotonicClockPort;
use atago_core::vault_v2::types::ActorId as V2ActorId;
use atago_vault_sql::projection::{CatalogCacheSnapshotItem, LwwCatalogSnapshotItem};
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

const TENANT_ID: [u8; UUID_LEN] = [0x61; UUID_LEN];
const DEVICE_ID_BYTES: [u8; UUID_LEN] = [0x62; UUID_LEN];
const OWNER_ACTOR_BYTES: [u8; UUID_LEN] = [0x63; UUID_LEN];
const CASHIER_ACTOR_BYTES: [u8; UUID_LEN] = [0x64; UUID_LEN];
const ITEM_ID_BYTES: [u8; UUID_LEN] = [0x65; UUID_LEN];
const OWNER_SEED: [u8; ED25519_SEED_LEN] = [0x71; ED25519_SEED_LEN];
const CASHIER_SEED: [u8; ED25519_SEED_LEN] = [0x72; ED25519_SEED_LEN];
const DEVICE_SEED: [u8; ED25519_SEED_LEN] = [0x73; ED25519_SEED_LEN];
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
    unix_us: Arc<AtomicU64>,
}

impl ControlledClock {
    fn new(mono: u64, unix: i64) -> Self {
        Self {
            mono_us: Arc::new(AtomicU64::new(mono)),
            unix_us: Arc::new(AtomicU64::new(u64::try_from(unix).unwrap_or(0))),
        }
    }

    fn advance_secs(&self, secs: u64) {
        self.mono_us
            .fetch_add(secs.saturating_mul(MICROS_PER_SEC), Ordering::SeqCst);
        self.unix_us
            .fetch_add(secs.saturating_mul(MICROS_PER_SEC), Ordering::SeqCst);
    }
}

impl TimeSource for ControlledClock {
    fn now_monotonic_micros(&self) -> u64 {
        self.mono_us.load(Ordering::SeqCst)
    }

    fn now_unix_micros(&self) -> i64 {
        i64::try_from(self.unix_us.load(Ordering::SeqCst)).unwrap_or(0)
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
            self.0 = self.0.wrapping_add(19);
            *slot = self.0;
        }
        Ok(())
    }
}

struct SpyLocker {
    fail_with: Option<MemlockDegradedReason>,
    lock_calls: AtomicUsize,
    unlock_calls: AtomicUsize,
    saw_all_zero_at_unlock: AtomicBool,
}

impl SpyLocker {
    fn succeeding() -> Arc<Self> {
        Arc::new(Self {
            fail_with: None,
            lock_calls: AtomicUsize::new(0),
            unlock_calls: AtomicUsize::new(0),
            saw_all_zero_at_unlock: AtomicBool::new(true),
        })
    }

    fn failing(reason: MemlockDegradedReason) -> Arc<Self> {
        Arc::new(Self {
            fail_with: Some(reason),
            lock_calls: AtomicUsize::new(0),
            unlock_calls: AtomicUsize::new(0),
            saw_all_zero_at_unlock: AtomicBool::new(true),
        })
    }
}

impl SecretMemoryLocker for SpyLocker {
    fn lock_page(&self, page: &[u8]) -> Result<(), MemlockDegradedReason> {
        self.lock_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(reason) = self.fail_with {
            return Err(reason);
        }
        if page.len() < atago_vault_platform::MIN_KEY_PAGE_BYTES {
            return Err(MemlockDegradedReason::OsCallFailed(-1));
        }
        Ok(())
    }

    fn unlock_page(&self, page: &[u8]) -> Result<(), MemlockDegradedReason> {
        self.unlock_calls.fetch_add(1, Ordering::SeqCst);
        if !page.iter().all(|b| *b == 0) {
            self.saw_all_zero_at_unlock.store(false, Ordering::SeqCst);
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
    Zeroizing::new(b"654321".to_vec())
}

fn wrong_pin() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(b"000000".to_vec())
}

fn actor_creds(
    actor_bytes: [u8; UUID_LEN],
    seed: [u8; ED25519_SEED_LEN],
) -> Result<ActorCredentials, DomainError> {
    Ok(ActorCredentials {
        signer: SoftwareEd25519ActorSigner::new(
            ActorId::from_bytes(actor_bytes),
            Zeroizing::new(seed),
        ),
        cert_validity: CertValidityWindow::new(BASE_UNIX_US - DAY_US, BASE_UNIX_US + 30 * DAY_US)?,
    })
}

fn sign_capability_cert(
    actor_bytes: [u8; UUID_LEN],
    actions: &[&str],
    signer_seed: [u8; ED25519_SEED_LEN],
) -> Result<(Vec<u8>, [u8; 64]), DomainError> {
    let nb = u64::try_from(BASE_UNIX_US - DAY_US).map_err(|_| DomainError::InvalidTimestamp)?;
    let na =
        u64::try_from(BASE_UNIX_US + 30 * DAY_US).map_err(|_| DomainError::InvalidTimestamp)?;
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
    locker: Option<Arc<dyn SecretMemoryLocker>>,
) -> Result<TestEngine, Box<dyn std::error::Error>> {
    let device_id = DeviceId::from_bytes(DEVICE_ID_BYTES);
    let owner_pub = SigningKey::from_bytes(&OWNER_SEED)
        .verifying_key()
        .to_bytes();
    let cfg = EngineRuntimeConfig::new(
        "Warung Uji K3-alpha",
        device_id,
        TENANT_ID,
        dir.0.join("pin_state.bin"),
        dir.0.join("vault_dek.blob"),
        dir.0.join("pos.sqlite"),
    )
    .with_trusted_owner_pub(owner_pub);
    let mut engine = ClientEngineCore::open(
        cfg,
        TestSecret([0x77; KDF_SECRET_LEN]),
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new(DEVICE_SEED)),
        DetEntropy(5),
        clock,
    )?;
    if let Some(custom) = locker {
        engine.set_secret_memory_locker(custom);
    }
    engine
        .dispatch_local(Intent::ProvisionVault(ProvisionVaultRequest {
            pin: test_pin(),
        }))
        .map_err(|(err, _)| err)?;
    Ok(engine)
}

fn load_sample_item_and_checkout(engine: &mut TestEngine) -> Result<(), ClientEngineError> {
    let item_id = ItemId::from_bytes(ITEM_ID_BYTES);
    let snapshot = vec![LwwCatalogSnapshotItem {
        item: CatalogCacheSnapshotItem {
            item_id,
            sku: Some("BRS-5KG".to_owned()),
            item_name: Some("Beras 5kg".to_owned()),
            selling_price_minor: Some(68_000),
            stock_qty_scaled: i64::try_from(QTY_SCALE * 10)
                .map_err(|_| ClientEngineError::InvalidQuantity)?,
            is_active: true,
        },
        sku_wm: LwwWatermark::default(),
        item_name_wm: LwwWatermark::default(),
        price_wm: LwwWatermark::default(),
        is_active_wm: LwwWatermark::default(),
    }];
    engine
        .dispatch_local(Intent::LoadCatalogSnapshot {
            snapshot,
            quarantined_ids: BTreeSet::new(),
        })
        .map_err(|(e, _)| e)?;
    engine
        .dispatch_local(Intent::AddCartItem {
            item_id,
            qty_scaled: QTY_SCALE,
        })
        .map_err(|(e, _)| e)?;
    let out = engine
        .dispatch_local(Intent::CheckoutSale {
            cash_received_minor: Some(70_000),
        })
        .map_err(|(e, _)| e)?;
    assert!(out.state.last_receipt.is_some());
    Ok(())
}

#[test]
fn os_memlock_cashier_unlock_checkout_and_shift_lock_clears_status(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("k3a_os_cashier")?;
    let clock = ControlledClock::new(1_000, BASE_UNIX_US);
    let mut engine = open_provisioned_engine(&dir, clock, None)?;
    assert_eq!(engine.memlock_status(), None);
    assert_eq!(engine.view_state().memlock_status, None);

    let out = engine
        .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: test_pin(),
            actor: actor_creds(CASHIER_ACTOR_BYTES, CASHIER_SEED)?,
        }))
        .map_err(|(err, _)| err)?;
    assert_eq!(out.state.vault_status, VaultUiStatus::Unlocked);
    assert!(matches!(
        out.state.memlock_status,
        Some(
            MemlockStatus::Locked { .. }
                | MemlockStatus::Degraded {
                    reason: MemlockDegradedReason::QuotaExceeded
                        | MemlockDegradedReason::PermissionDenied
                }
        )
    ));
    load_sample_item_and_checkout(&mut engine)?;

    let shift_out = engine.lock_shift_change();
    assert_eq!(shift_out.state.vault_status, VaultUiStatus::Locked);
    assert_eq!(shift_out.state.memlock_status, None);
    assert_eq!(engine.memlock_status(), None);
    Ok(())
}

#[test]
fn quota_exhausted_degrades_gracefully_and_still_records_signed_sales(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("k3a_degraded")?;
    let clock = ControlledClock::new(2_000, BASE_UNIX_US);
    let spy = SpyLocker::failing(MemlockDegradedReason::QuotaExceeded);
    let mut engine = open_provisioned_engine(&dir, clock, Some(Arc::clone(&spy) as _))?;

    let out = engine
        .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: test_pin(),
            actor: actor_creds(CASHIER_ACTOR_BYTES, CASHIER_SEED)?,
        }))
        .map_err(|(err, _)| err)?;
    assert_eq!(out.state.vault_status, VaultUiStatus::Unlocked);
    assert_eq!(
        out.state.memlock_status,
        Some(MemlockStatus::Degraded {
            reason: MemlockDegradedReason::QuotaExceeded
        })
    );
    load_sample_item_and_checkout(&mut engine)?;
    assert_eq!(spy.lock_calls.load(Ordering::SeqCst), 1);
    assert_eq!(spy.unlock_calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn idle_five_minutes_zeroizes_and_unlocks_memlock_page_and_blocks_record(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("k3a_idle_5m")?;
    let clock = ControlledClock::new(10_000, BASE_UNIX_US);
    let spy = SpyLocker::succeeding();
    let mut engine = open_provisioned_engine(&dir, clock.clone(), Some(Arc::clone(&spy) as _))?;

    let _ = engine
        .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: test_pin(),
            actor: actor_creds(CASHIER_ACTOR_BYTES, CASHIER_SEED)?,
        }))
        .map_err(|(err, _)| err)?;
    assert_eq!(spy.lock_calls.load(Ordering::SeqCst), 1);
    assert_eq!(spy.unlock_calls.load(Ordering::SeqCst), 0);

    load_sample_item_and_checkout(&mut engine)?;

    // Advance 5 minutes (IDLE_LOCK_TIMEOUT_SECS) and attempt another write/poll.
    clock.advance_secs(IDLE_LOCK_TIMEOUT_SECS);
    let item_id = ItemId::from_bytes(ITEM_ID_BYTES);
    let locked_err = engine.dispatch_local(Intent::AddCartItem {
        item_id,
        qty_scaled: QTY_SCALE,
    });
    match locked_err {
        Err((ClientEngineError::SessionLocked(SessionLockReason::IdleTimeout), evts)) => {
            assert!(evts.iter().any(|e| matches!(
                e,
                EngineEvent::SessionLocked {
                    reason: SessionLockReason::IdleTimeout,
                    ..
                }
            )));
        }
        other => return Err(format!("expected SessionLocked(IdleTimeout), got {other:?}").into()),
    }

    assert_eq!(spy.unlock_calls.load(Ordering::SeqCst), 1);
    assert!(spy.saw_all_zero_at_unlock.load(Ordering::SeqCst));
    assert_eq!(engine.memlock_status(), None);
    assert_eq!(engine.view_state().memlock_status, None);

    // Subsequent signed record must stay blocked with VaultLocked until re-unlocked.
    let retry = engine.dispatch_local(Intent::UpsertCatalogItem {
        item_id,
        sku: Some("BRS-5KG".to_owned()),
        item_name: Some("Beras 5kg".to_owned()),
        selling_price_minor: Some(68_000),
        is_active: Some(true),
    });
    assert!(matches!(retry, Err((ClientEngineError::VaultLocked, _))));

    // Re-unlock allocates and locks a fresh key page.
    let relogin = engine
        .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: test_pin(),
            actor: actor_creds(CASHIER_ACTOR_BYTES, CASHIER_SEED)?,
        }))
        .map_err(|(err, _)| err)?;
    assert_eq!(relogin.state.vault_status, VaultUiStatus::Unlocked);
    assert_eq!(spy.lock_calls.load(Ordering::SeqCst), 2);
    assert_eq!(spy.unlock_calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn failed_owner_proof_and_pin_wipe_zeroize_and_unlock_key_page(
) -> Result<(), Box<dyn std::error::Error>> {
    struct TestMonoMs(Arc<AtomicU64>);
    impl MonotonicClockPort for TestMonoMs {
        fn now_mono_ms(&self) -> Result<u64, ClockError> {
            Ok(self.0.load(Ordering::Relaxed))
        }
    }
    let dir = TempDirGuard::new("k3a_owner_and_wipe")?;
    let clock = ControlledClock::new(5_000, BASE_UNIX_US);
    let mono_ms = Arc::new(AtomicU64::new(1_000));
    let fast = KdfParams::new(8, 1, 1).unwrap_or_else(|_| KdfParams::hardware_tier());
    let spy = SpyLocker::succeeding();
    let device_id = DeviceId::from_bytes(DEVICE_ID_BYTES);
    let owner_pub = SigningKey::from_bytes(&OWNER_SEED)
        .verifying_key()
        .to_bytes();
    let cfg = EngineRuntimeConfig::new(
        "Warung Uji K3-alpha V2",
        device_id,
        TENANT_ID,
        dir.0.join("pin_state.bin"),
        dir.0.join("vault_dek.blob"),
        dir.0.join("pos.sqlite"),
    )
    .with_trusted_owner_pub(owner_pub);
    let mut engine = ClientEngineCore::open(
        cfg,
        TestSecret([0x77; KDF_SECRET_LEN]),
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new(DEVICE_SEED)),
        DetEntropy(5),
        clock,
    )?
    .with_monotonic_clock(Arc::new(TestMonoMs(Arc::clone(&mono_ms))))
    .with_vault_v2_expected_kdf(fast);
    engine.set_secret_memory_locker(Arc::clone(&spy) as _);
    engine
        .dispatch_local(Intent::EnrollOwnerV2(EnrollOwnerV2Request {
            owner_actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            owner_pin: test_pin(),
            owner_ed25519_seed: Zeroizing::new(OWNER_SEED),
            kdf_params: fast,
            tier_policy: VaultTierPolicy::HighValue,
            requested_policy: RequestedPinPolicy::WipeAfter(5),
        }))
        .map_err(|(err, _)| err)?;

    let validity = CertValidityWindow::new(BASE_UNIX_US - DAY_US, BASE_UNIX_US + 30 * DAY_US)?;
    let (cert_cbor, owner_sig) = sign_capability_cert(
        OWNER_ACTOR_BYTES,
        &[OWNER_HPP_CAPABILITY_ACTION],
        OWNER_SEED,
    )?;
    let owner_out = engine
        .dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
            actor_id: V2ActorId(OWNER_ACTOR_BYTES),
            pin: test_pin(),
            cert_validity: validity,
            proof: OwnerSessionProof::DirectOwnerKey {
                cert_cbor,
                owner_sig_ed25519: owner_sig,
                required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }))
        .map_err(|(err, _)| err)?;
    assert_eq!(owner_out.state.vault_status, VaultUiStatus::Unlocked);
    assert!(spy.lock_calls.load(Ordering::SeqCst) > spy.unlock_calls.load(Ordering::SeqCst));

    engine
        .dispatch_local(Intent::EnrollCashierV2(EnrollCashierV2Request {
            cashier_actor_id: V2ActorId(CASHIER_ACTOR_BYTES),
            cashier_pin: Zeroizing::new(b"112233".to_vec()),
            cashier_ed25519_seed: Zeroizing::new(CASHIER_SEED),
            kdf_params: fast,
        }))
        .map_err(|(err, _)| err)?;

    // Failed UnlockOwnerVaultV2 (wrong capability action) must zeroize & unlock all pages immediately.
    let (bad_cert, bad_sig) = sign_capability_cert(OWNER_ACTOR_BYTES, &["sale"], OWNER_SEED)?;
    let bad_res = engine.dispatch_local(Intent::UnlockOwnerVaultV2(UnlockOwnerVaultV2Request {
        actor_id: V2ActorId(OWNER_ACTOR_BYTES),
        pin: test_pin(),
        cert_validity: validity,
        proof: OwnerSessionProof::DirectOwnerKey {
            cert_cbor: bad_cert,
            owner_sig_ed25519: bad_sig,
            required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
        },
    }));
    assert!(matches!(
        bad_res,
        Err((ClientEngineError::OwnerRoleRequired, _))
    ));
    assert_eq!(
        spy.lock_calls.load(Ordering::SeqCst),
        spy.unlock_calls.load(Ordering::SeqCst)
    );
    assert!(spy.saw_all_zero_at_unlock.load(Ordering::SeqCst));
    assert_eq!(engine.memlock_status(), None);

    // Unlock cashier again, then trigger 5 wrong PINs -> wipe must zeroize & unlock all pages.
    let _ = engine
        .dispatch_local(Intent::UnlockVaultV2(UnlockVaultV2Request {
            actor_id: V2ActorId(CASHIER_ACTOR_BYTES),
            pin: Zeroizing::new(b"112233".to_vec()),
            cert_validity: validity,
        }))
        .map_err(|(err, _)| err)?;

    let mut saw_wipe = false;
    for i in 0..5u64 {
        mono_ms.store(10_000 + i * 600_000, Ordering::Relaxed);
        let res = engine.dispatch_local(Intent::UnlockVaultV2(UnlockVaultV2Request {
            actor_id: V2ActorId(CASHIER_ACTOR_BYTES),
            pin: wrong_pin(),
            cert_validity: validity,
        }));
        if matches!(res, Err((ClientEngineError::PinWipeRequired, _))) {
            saw_wipe = true;
            break;
        }
    }
    assert!(saw_wipe);
    assert_eq!(
        spy.lock_calls.load(Ordering::SeqCst),
        spy.unlock_calls.load(Ordering::SeqCst)
    );
    assert!(spy.saw_all_zero_at_unlock.load(Ordering::SeqCst));
    assert_eq!(engine.memlock_status(), None);
    Ok(())
}

const K3B_TICK_BEFORE_EXPIRY_SECS: u64 = IDLE_LOCK_TIMEOUT_SECS - 1;
const K3B_PAST_EXPIRY_SECS: u64 = 2;

#[test]
fn k3_beta_tick_is_inert_while_locked_and_never_extends_idle_lock(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("k3b_tick_idle")?;
    let clock = ControlledClock::new(10_000, BASE_UNIX_US);
    let mut engine = open_provisioned_engine(&dir, clock.clone(), None)?;
    assert!(engine.run_storage_maintenance_tick()?.is_none());

    engine
        .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: test_pin(),
            actor: actor_creds(CASHIER_ACTOR_BYTES, CASHIER_SEED)?,
        }))
        .map_err(|(err, _)| err)?;
    clock.advance_secs(K3B_TICK_BEFORE_EXPIRY_SECS);
    assert!(engine.run_storage_maintenance_tick()?.is_none());
    clock.advance_secs(K3B_PAST_EXPIRY_SECS);
    let locked = engine.dispatch_local(Intent::AddCartItem {
        item_id: ItemId::from_bytes(ITEM_ID_BYTES),
        qty_scaled: QTY_SCALE,
    });
    assert!(matches!(
        locked,
        Err((
            ClientEngineError::SessionLocked(SessionLockReason::IdleTimeout),
            _
        ))
    ));
    assert!(engine.run_storage_maintenance_tick()?.is_none());
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// K3-gamma Fase 2 (ADR-0165): blackbox hooks in the engine, background writer, fail-soft.
// ---------------------------------------------------------------------------------------------

const BB_SECRET: [u8; KDF_SECRET_LEN] = [0x77; KDF_SECRET_LEN];
const BB_WAIT_SECS: u64 = 10;
const BB_GATE_TIMEOUT_SECS: u64 = 30;
const BB_CASHIER_BUDGET_SECS: u64 = 20;
const BB_CLOCK_START_MICROS: u64 = 1_000 * MICROS_PER_SEC;
const BB_ROLLBACK_SECS: u64 = 60;
const BB_PAST_THROTTLE_SECS: u64 = 100;
const BB_HOUR_SECS: u64 = 3_600;

#[derive(Default)]
struct SharedFiles {
    files: BTreeMap<PathBuf, Vec<u8>>,
    fail_writes: bool,
    gate_closed: bool,
}

#[derive(Clone, Default)]
struct SharedIo {
    state: Arc<(Mutex<SharedFiles>, Condvar)>,
}

fn poisoned() -> io::Error {
    io::Error::other("kunci rusak")
}

fn bb_range() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "rentang tidak sah")
}

impl SharedIo {
    fn set_fail(&self, fail: bool) {
        if let Ok(mut st) = self.state.0.lock() {
            st.fail_writes = fail;
        }
    }

    fn set_gate(&self, closed: bool) {
        if let Ok(mut st) = self.state.0.lock() {
            st.gate_closed = closed;
        }
        self.state.1.notify_all();
    }

    fn files(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        self.state
            .0
            .lock()
            .map(|st| st.files.clone())
            .unwrap_or_default()
    }

    fn latest(
        &self,
        base: &Path,
    ) -> Result<atago_client_engine::blackbox_seal::OpenedBlackbox, String> {
        let mut io = self.clone();
        read_latest_slot(&mut io, base, &bb_key(), &bb_ctx())
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "tidak ada slot blackbox yang sah".to_owned())
    }
}

impl StoreIo for SharedIo {
    fn read_exact_at(&mut self, path: &Path, buf: &mut [u8], offset: u64) -> io::Result<()> {
        let st = self.state.0.lock().map_err(|_| poisoned())?;
        let data = st
            .files
            .get(path)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "tidak ada"))?;
        let start = usize::try_from(offset).map_err(|_| bb_range())?;
        let end = start.checked_add(buf.len()).ok_or_else(bb_range)?;
        let src = data.get(start..end).ok_or_else(bb_range)?;
        buf.copy_from_slice(src);
        Ok(())
    }

    fn write_all_at(&mut self, path: &Path, buf: &[u8], offset: u64) -> io::Result<()> {
        let (lock, cvar) = &*self.state;
        let mut st = lock.lock().map_err(|_| poisoned())?;
        if st.gate_closed {
            let timeout = Duration::from_secs(BB_GATE_TIMEOUT_SECS);
            let (guard, _) = cvar
                .wait_timeout_while(st, timeout, |s| s.gate_closed)
                .map_err(|_| poisoned())?;
            st = guard;
        }
        if st.fail_writes {
            return Err(io::Error::other("disk penuh"));
        }
        let start = usize::try_from(offset).map_err(|_| bb_range())?;
        let end = start.checked_add(buf.len()).ok_or_else(bb_range)?;
        let data = st.files.entry(path.to_path_buf()).or_default();
        if data.len() < end {
            data.resize(end, 0);
        }
        data.get_mut(start..end)
            .ok_or_else(bb_range)?
            .copy_from_slice(buf);
        Ok(())
    }

    fn sync_all(&mut self, _path: &Path) -> io::Result<()> {
        Ok(())
    }

    fn sync_parent_dir(&mut self, _path: &Path) -> io::Result<()> {
        Ok(())
    }

    fn exists(&mut self, path: &Path) -> bool {
        self.state
            .0
            .lock()
            .map(|st| st.files.contains_key(path))
            .unwrap_or(false)
    }

    fn remove_file(&mut self, path: &Path) -> io::Result<()> {
        self.state
            .0
            .lock()
            .map_err(|_| poisoned())?
            .files
            .remove(path);
        Ok(())
    }

    fn len(&mut self, path: &Path) -> io::Result<u64> {
        let st = self.state.0.lock().map_err(|_| poisoned())?;
        let data = st
            .files
            .get(path)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "tidak ada"))?;
        u64::try_from(data.len()).map_err(|_| bb_range())
    }
}

impl ControlledClock {
    fn rewind_secs(&self, secs: u64) {
        self.mono_us
            .fetch_sub(secs.saturating_mul(MICROS_PER_SEC), Ordering::SeqCst);
    }
}

fn bb_ctx() -> BlackboxContext {
    BlackboxContext {
        device_id: DEVICE_ID_BYTES,
        tenant_id: TENANT_ID,
    }
}

fn bb_key() -> atago_client_engine::blackbox_seal::BlackboxKey {
    derive_blackbox_key(&BB_SECRET, &bb_ctx())
}

fn bb_base(dir: &TempDirGuard) -> PathBuf {
    dir.0.join("vault_dek.blob")
}

fn bb_clock() -> ControlledClock {
    ControlledClock::new(BB_CLOCK_START_MICROS, BASE_UNIX_US)
}

fn bb_wait(mut cond: impl FnMut() -> bool) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(BB_WAIT_SECS);
    while Instant::now() < deadline {
        if cond() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Err("waktu habis menunggu penulis blackbox".to_owned())
}

fn bb_engine(
    dir: &TempDirGuard,
    clock: ControlledClock,
    io: &SharedIo,
) -> Result<TestEngine, Box<dyn std::error::Error>> {
    let mut engine = open_provisioned_engine(dir, clock, None)?;
    engine.set_blackbox_io(Box::new(io.clone()));
    Ok(engine)
}

fn bb_reopen_engine(
    dir: &TempDirGuard,
    clock: ControlledClock,
    io: &SharedIo,
) -> Result<TestEngine, Box<dyn std::error::Error>> {
    let device_id = DeviceId::from_bytes(DEVICE_ID_BYTES);
    let owner_pub = SigningKey::from_bytes(&OWNER_SEED)
        .verifying_key()
        .to_bytes();
    let cfg = EngineRuntimeConfig::new(
        "Warung Uji K3-gamma",
        device_id,
        TENANT_ID,
        dir.0.join("pin_state.bin"),
        dir.0.join("vault_dek.blob"),
        dir.0.join("pos.sqlite"),
    )
    .with_trusted_owner_pub(owner_pub);
    let mut engine = ClientEngineCore::open(
        cfg,
        TestSecret(BB_SECRET),
        HwSecurity,
        SoftwareEd25519DeviceSigner::new(device_id, Zeroizing::new(DEVICE_SEED)),
        DetEntropy(5),
        clock,
    )?;
    engine.set_blackbox_io(Box::new(io.clone()));
    Ok(engine)
}

fn bb_unlock(engine: &mut TestEngine) -> Result<(), Box<dyn std::error::Error>> {
    engine
        .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: test_pin(),
            actor: actor_creds(CASHIER_ACTOR_BYTES, CASHIER_SEED)?,
        }))
        .map_err(|(err, _)| err)?;
    Ok(())
}

fn bb_probe_intent() -> Intent {
    Intent::AddCartItem {
        item_id: ItemId::from_bytes(ITEM_ID_BYTES),
        qty_scaled: QTY_SCALE,
    }
}

fn bb_rollback(
    engine: &mut TestEngine,
    clock: &ControlledClock,
) -> Result<(), Box<dyn std::error::Error>> {
    clock.rewind_secs(BB_ROLLBACK_SECS);
    match engine.dispatch_local(bb_probe_intent()) {
        Err((ClientEngineError::SessionLocked(SessionLockReason::ClockRollback), _)) => Ok(()),
        other => Err(format!("diharapkan ClockRollback, dapat {other:?}").into()),
    }
}

fn bb_codes(
    opened: &atago_client_engine::blackbox_seal::OpenedBlackbox,
) -> Result<Vec<(u16, u32)>, String> {
    let records = decode_snapshot(&opened.snapshot).map_err(|e| e.to_string())?;
    Ok(records.iter().map(|r| (r.code, r.arg)).collect())
}

fn bb_has(codes: &[(u16, u32)], code: BlackboxCode, arg: u32) -> bool {
    codes.contains(&(code.as_u16(), arg))
}

fn bb_has_code(codes: &[(u16, u32)], code: BlackboxCode) -> bool {
    codes.iter().any(|(c, _)| *c == code.as_u16())
}

#[test]
fn k3g_clock_rollback_flushes_sealed_blackbox_while_locked(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("k3g_rollback")?;
    let clock = bb_clock();
    let io = SharedIo::default();
    let mut engine = bb_engine(&dir, clock.clone(), &io)?;
    assert_eq!(engine.blackbox_stats().records, 1);
    bb_unlock(&mut engine)?;
    bb_rollback(&mut engine, &clock)?;
    assert_eq!(engine.view_state().vault_status, VaultUiStatus::Locked);
    bb_wait(|| engine.blackbox_stats().flush_ok >= 1)?;
    let opened = io.latest(&bb_base(&dir))?;
    assert_eq!(opened.flush_seq, 1);
    let codes = bb_codes(&opened)?;
    assert!(bb_has(&codes, BlackboxCode::EngineOpened, 0));
    assert!(bb_has(&codes, BlackboxCode::VaultUnlocked, 0));
    assert!(bb_has(
        &codes,
        BlackboxCode::SessionLocked,
        LOCK_REASON_ARG_CLOCK_ROLLBACK
    ));
    Ok(())
}

#[test]
fn k3g_idle_and_shift_locks_are_recorded_without_flush() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("k3g_idle")?;
    let clock = bb_clock();
    let io = SharedIo::default();
    let mut engine = bb_engine(&dir, clock.clone(), &io)?;
    bb_unlock(&mut engine)?;
    clock.advance_secs(IDLE_LOCK_TIMEOUT_SECS);
    let locked = engine.dispatch_local(bb_probe_intent());
    assert!(matches!(
        locked,
        Err((
            ClientEngineError::SessionLocked(SessionLockReason::IdleTimeout),
            _
        ))
    ));
    bb_unlock(&mut engine)?;
    let _ = engine.lock_shift_change();
    let stats = engine.blackbox_stats();
    assert_eq!(stats.flush_requests, 0);
    assert!(stats.records >= 5, "records={}", stats.records);
    assert!(io.files().is_empty());
    Ok(())
}

#[test]
fn k3g_pin_wipe_flushes_blackbox() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("k3g_wipe")?;
    let clock = bb_clock();
    let io = SharedIo::default();
    let mut engine = bb_engine(&dir, clock, &io)?;
    for _ in 0..4 {
        let err = engine.dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: wrong_pin(),
            actor: actor_creds(CASHIER_ACTOR_BYTES, CASHIER_SEED)?,
        }));
        assert!(matches!(
            err,
            Err((ClientEngineError::InvalidPin { .. }, _))
        ));
    }
    let fifth = engine.dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
        pin: wrong_pin(),
        actor: actor_creds(CASHIER_ACTOR_BYTES, CASHIER_SEED)?,
    }));
    assert!(matches!(
        fifth,
        Err((ClientEngineError::PinWipeRequired, _))
    ));
    bb_wait(|| engine.blackbox_stats().flush_ok >= 1)?;
    let codes = bb_codes(&io.latest(&bb_base(&dir))?)?;
    assert!(bb_has(
        &codes,
        BlackboxCode::SessionLocked,
        LOCK_REASON_ARG_PIN_WIPE
    ));
    assert!(bb_has_code(&codes, BlackboxCode::CommandFailed));
    Ok(())
}

#[test]
fn k3g_ordinary_command_error_is_recorded_without_flush() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = TempDirGuard::new("k3g_ordinary")?;
    let io = SharedIo::default();
    let mut engine = bb_engine(&dir, bb_clock(), &io)?;
    bb_unlock(&mut engine)?;
    let before = engine.blackbox_stats().records;
    let missing = engine.dispatch_local(bb_probe_intent());
    assert!(matches!(missing, Err((ClientEngineError::ItemNotFound, _))));
    let after = engine.blackbox_stats();
    assert_eq!(after.records, before + 1);
    assert_eq!(after.flush_requests, 0);
    Ok(())
}

#[test]
fn k3g_flush_is_throttled_then_retried_on_next_tick() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("k3g_throttle")?;
    let clock = bb_clock();
    let io = SharedIo::default();
    let mut engine = bb_engine(&dir, clock.clone(), &io)?;
    bb_unlock(&mut engine)?;
    bb_rollback(&mut engine, &clock)?;
    bb_wait(|| engine.blackbox_stats().flush_ok >= 1)?;
    bb_unlock(&mut engine)?;
    bb_rollback(&mut engine, &clock)?;
    assert_eq!(engine.blackbox_stats().flush_requests, 1);
    clock.advance_secs(BB_HOUR_SECS);
    assert!(engine.poll_lock_state().is_none());
    assert_eq!(engine.blackbox_stats().flush_requests, 2);
    bb_wait(|| engine.blackbox_stats().flush_ok >= 2)?;
    assert_eq!(io.latest(&bb_base(&dir))?.flush_seq, 2);
    Ok(())
}

#[test]
fn k3g_stalled_writer_never_blocks_cashier_dispatch() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("k3g_stall")?;
    let clock = bb_clock();
    let io = SharedIo::default();
    io.set_gate(true);
    let mut engine = bb_engine(&dir, clock.clone(), &io)?;
    bb_unlock(&mut engine)?;
    bb_rollback(&mut engine, &clock)?;
    let started = Instant::now();
    bb_unlock(&mut engine)?;
    clock.advance_secs(BB_PAST_THROTTLE_SECS);
    let ids: BTreeSet<EventId> = [EventId::from_bytes([0x83; UUID_LEN])]
        .into_iter()
        .collect();
    engine
        .dispatch_local(Intent::LoadCatalogSnapshot {
            snapshot: Vec::new(),
            quarantined_ids: ids,
        })
        .map_err(|(err, _)| err)?;
    assert!(started.elapsed() < Duration::from_secs(BB_CASHIER_BUDGET_SECS));
    let stalled = engine.blackbox_stats();
    assert_eq!(stalled.flush_requests, 1);
    assert!(stalled.coalesced >= 1);
    io.set_gate(false);
    bb_wait(|| engine.blackbox_stats().flush_ok >= 1)?;
    clock.advance_secs(BB_PAST_THROTTLE_SECS);
    let _ = engine.poll_lock_state();
    bb_wait(|| engine.blackbox_stats().flush_ok >= 2)?;
    Ok(())
}

#[test]
fn k3g_disk_failure_is_fail_soft_keeps_ring_and_retries() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = TempDirGuard::new("k3g_diskfail")?;
    let clock = bb_clock();
    let io = SharedIo::default();
    io.set_fail(true);
    let mut engine = bb_engine(&dir, clock.clone(), &io)?;
    bb_unlock(&mut engine)?;
    bb_rollback(&mut engine, &clock)?;
    bb_wait(|| engine.blackbox_stats().flush_failed >= 1)?;
    assert!(io.files().is_empty());
    assert!(engine.blackbox_stats().records >= 3);
    bb_unlock(&mut engine)?;
    io.set_fail(false);
    clock.advance_secs(BB_PAST_THROTTLE_SECS);
    let _ = engine.poll_lock_state();
    bb_wait(|| engine.blackbox_stats().flush_ok >= 1)?;
    let codes = bb_codes(&io.latest(&bb_base(&dir))?)?;
    assert!(bb_has_code(&codes, BlackboxCode::FlushFailed));
    assert!(bb_has_code(&codes, BlackboxCode::VaultUnlocked));
    Ok(())
}

#[test]
fn k3g_quarantine_flushes_only_for_ids_not_seen_before() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("k3g_quarantine")?;
    let clock = bb_clock();
    let io = SharedIo::default();
    let mut engine = bb_engine(&dir, clock.clone(), &io)?;
    bb_unlock(&mut engine)?;
    let first: BTreeSet<EventId> = [EventId::from_bytes([0x81; UUID_LEN])]
        .into_iter()
        .collect();
    let load = |engine: &mut TestEngine, ids: &BTreeSet<EventId>| {
        engine
            .dispatch_local(Intent::LoadCatalogSnapshot {
                snapshot: Vec::new(),
                quarantined_ids: ids.clone(),
            })
            .map(|_| ())
            .map_err(|(err, _)| err)
    };
    load(&mut engine, &first)?;
    assert_eq!(engine.blackbox_stats().flush_requests, 1);
    bb_wait(|| engine.blackbox_stats().flush_ok >= 1)?;
    let codes = bb_codes(&io.latest(&bb_base(&dir))?)?;
    assert!(bb_has(&codes, BlackboxCode::QuarantineObserved, 1));
    clock.advance_secs(BB_PAST_THROTTLE_SECS);
    load(&mut engine, &first)?;
    assert_eq!(engine.blackbox_stats().flush_requests, 1);
    let mut grown = first.clone();
    grown.insert(EventId::from_bytes([0x82; UUID_LEN]));
    clock.advance_secs(BB_PAST_THROTTLE_SECS);
    load(&mut engine, &grown)?;
    assert_eq!(engine.blackbox_stats().flush_requests, 2);
    Ok(())
}

#[test]
fn k3g_sealed_files_are_bounded_and_secret_free() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("k3g_secretfree")?;
    let clock = bb_clock();
    let io = SharedIo::default();
    let mut engine = bb_engine(&dir, clock.clone(), &io)?;
    bb_unlock(&mut engine)?;
    bb_rollback(&mut engine, &clock)?;
    bb_wait(|| engine.blackbox_stats().flush_ok >= 1)?;
    let files = io.files();
    assert!(!files.is_empty() && files.len() <= 2);
    let pin = test_pin();
    for (path, bytes) in &files {
        assert_eq!(bytes.len(), BLACKBOX_SEALED_BYTES, "{path:?}");
        assert!(!bytes.windows(BB_SECRET.len()).any(|w| w == BB_SECRET));
        assert!(!bytes.windows(pin.len()).any(|w| w == pin.as_slice()));
    }
    let debug = format!("{engine_stats:?}", engine_stats = engine.blackbox_stats());
    assert!(!debug.contains("654321"));
    Ok(())
}

#[test]
fn k3g_flush_sequence_continues_after_restart() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("k3g_restart")?;
    let clock = bb_clock();
    let io = SharedIo::default();
    {
        let mut first = bb_engine(&dir, clock.clone(), &io)?;
        bb_unlock(&mut first)?;
        bb_rollback(&mut first, &clock)?;
        bb_wait(|| first.blackbox_stats().flush_ok >= 1)?;
    }
    let mut second = bb_reopen_engine(&dir, clock.clone(), &io)?;
    bb_unlock(&mut second)?;
    bb_rollback(&mut second, &clock)?;
    bb_wait(|| second.blackbox_stats().flush_ok >= 1)?;
    assert_eq!(io.latest(&bb_base(&dir))?.flush_seq, 2);
    assert_eq!(io.files().len(), 2);
    Ok(())
}
