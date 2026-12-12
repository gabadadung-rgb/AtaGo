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
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use atago_client_engine::{
    ActorCredentials, ClientEngineCore, ClientEngineError, EngineEvent, EngineRuntimeConfig,
    Intent, MemlockDegradedReason, MemlockStatus, OwnerSessionProof, ProvisionVaultRequest,
    SecretMemoryLocker, SessionLockReason, TimeSource, UnlockOwnerVaultRequest, UnlockVaultRequest,
    VaultUiStatus, OWNER_HPP_CAPABILITY_ACTION,
};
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
use atago_core::vault_policy::{
    DeviceMemoryMib, DevicePasscodeStatus, ProtectionLevel, VaultPlatform,
};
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
    let dir = TempDirGuard::new("k3a_owner_and_wipe")?;
    let clock = ControlledClock::new(5_000, BASE_UNIX_US);
    let spy = SpyLocker::succeeding();
    let mut engine = open_provisioned_engine(&dir, clock, Some(Arc::clone(&spy) as _))?;

    // Valid owner unlock with signed owner_hpp_read cert locks one page.
    let (cert_cbor, owner_sig) = sign_capability_cert(
        OWNER_ACTOR_BYTES,
        &[OWNER_HPP_CAPABILITY_ACTION],
        OWNER_SEED,
    )?;
    let owner_out = engine
        .dispatch_local(Intent::UnlockOwnerVault(UnlockOwnerVaultRequest {
            pin: test_pin(),
            actor: actor_creds(OWNER_ACTOR_BYTES, OWNER_SEED)?,
            proof: OwnerSessionProof::DirectOwnerKey {
                cert_cbor,
                owner_sig_ed25519: owner_sig,
                required_action: OWNER_HPP_CAPABILITY_ACTION.to_owned(),
            },
        }))
        .map_err(|(err, _)| err)?;
    assert_eq!(owner_out.state.vault_status, VaultUiStatus::Unlocked);
    assert_eq!(spy.lock_calls.load(Ordering::SeqCst), 1);

    // Failed UnlockOwnerVault (wrong capability action) must zeroize & unlock the new page immediately.
    let (bad_cert, bad_sig) = sign_capability_cert(OWNER_ACTOR_BYTES, &["sale"], OWNER_SEED)?;
    let bad_res = engine.dispatch_local(Intent::UnlockOwnerVault(UnlockOwnerVaultRequest {
        pin: test_pin(),
        actor: actor_creds(OWNER_ACTOR_BYTES, OWNER_SEED)?,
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
    assert_eq!(spy.lock_calls.load(Ordering::SeqCst), 2);
    assert_eq!(spy.unlock_calls.load(Ordering::SeqCst), 2);
    assert!(spy.saw_all_zero_at_unlock.load(Ordering::SeqCst));
    assert_eq!(engine.memlock_status(), None);

    // Unlock again, then trigger 5 wrong PINs -> wipe must zeroize & unlock.
    let _ = engine
        .dispatch_local(Intent::UnlockVault(UnlockVaultRequest {
            pin: test_pin(),
            actor: actor_creds(CASHIER_ACTOR_BYTES, CASHIER_SEED)?,
        }))
        .map_err(|(err, _)| err)?;
    assert_eq!(spy.lock_calls.load(Ordering::SeqCst), 3);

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
    assert_eq!(spy.unlock_calls.load(Ordering::SeqCst), 3);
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
