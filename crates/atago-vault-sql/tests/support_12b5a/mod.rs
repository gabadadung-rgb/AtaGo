//! Shared harness for the Fase 12B-5 alpha local table tests (`RFC 12B-5 P1/P2`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use atago_core::constants::{
    ED25519_SEED_LEN, MICROS_PER_SEC, MLDSA65_SEED_LEN, UUID_LEN, VAULT_DEK_LEN,
};
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ids::{ActorId, DeviceId};
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareMldsa65DeviceSigner};
use atago_core::vault_unlock::VaultSessionPort;
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::preset_state::{StoredCapabilityFlags, TenantPresetState};
use atago_vault_sql::provisional_sku::{
    NewProvisionalSku, ProvisionalInsertOutcome, MICROS_PER_UTC_DAY,
};
use zeroize::Zeroizing;

pub type TestGuard = GuardedDb<SoftwareEd25519ActorSigner, SoftwareMldsa65DeviceSigner>;
pub type TestResult = Result<(), Box<dyn std::error::Error>>;

pub const TENANT_A: [u8; UUID_LEN] = [0x11; UUID_LEN];
pub const TENANT_B: [u8; UUID_LEN] = [0x22; UUID_LEN];
pub const DEK_BYTE: u8 = 0x55;
pub const DAY: i64 = MICROS_PER_UTC_DAY;
pub const QUOTA: u32 = 20;

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct TempDirGuard(pub PathBuf);
impl TempDirGuard {
    pub fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "atago_12b5a_tables_{tag}_{}_{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub struct TestVaultSession {
    pub dek: [u8; VAULT_DEK_LEN],
    pub locked: bool,
    pub wipe_pending: bool,
}

impl TestVaultSession {
    pub fn unlocked(dek_byte: u8) -> Self {
        Self {
            dek: [dek_byte; VAULT_DEK_LEN],
            locked: false,
            wipe_pending: false,
        }
    }
}

impl VaultSessionPort for TestVaultSession {
    fn with_dek<R>(
        &mut self,
        _now: MonotonicMicros,
        f: impl FnOnce(&[u8; VAULT_DEK_LEN]) -> R,
    ) -> Result<R, DomainError> {
        if self.locked || self.wipe_pending {
            return Err(DomainError::VaultLocked);
        }
        Ok(f(&self.dek))
    }

    fn state(&mut self, _now: MonotonicMicros) -> LockState {
        if self.locked || self.wipe_pending {
            LockState::Locked
        } else {
            LockState::Unlocked
        }
    }

    fn require_unlocked(&mut self, _now: MonotonicMicros) -> Result<(), DomainError> {
        if self.locked || self.wipe_pending {
            Err(DomainError::VaultLocked)
        } else {
            Ok(())
        }
    }

    fn touch(&mut self, _now: MonotonicMicros) -> Result<(), DomainError> {
        self.require_unlocked(_now)
    }

    fn lock_on_shift_change(&mut self) {
        self.locked = true;
    }

    fn take_key_wipe_request(&mut self) -> bool {
        let was = self.wipe_pending;
        self.wipe_pending = false;
        was
    }
}

pub fn now() -> MonotonicMicros {
    MonotonicMicros(MICROS_PER_SEC)
}

pub fn dek() -> [u8; VAULT_DEK_LEN] {
    [DEK_BYTE; VAULT_DEK_LEN]
}

pub fn actor(tag: u8) -> ActorId {
    ActorId::from_bytes([tag; UUID_LEN])
}

pub fn item(tag: u8) -> [u8; UUID_LEN] {
    [tag; UUID_LEN]
}

pub fn open_guard(
    path: &Path,
    session: &mut TestVaultSession,
) -> Result<TestGuard, Box<dyn std::error::Error>> {
    let device_id = DeviceId::from_bytes([0x01; UUID_LEN]);
    let signer = SoftwareEd25519ActorSigner::new(
        ActorId::from_bytes([0xA1; UUID_LEN]),
        Zeroizing::new([0x31; ED25519_SEED_LEN]),
    );
    let mldsa =
        SoftwareMldsa65DeviceSigner::new(device_id, Zeroizing::new([0x41; MLDSA65_SEED_LEN]))?;
    let guard = GuardedDb::open(path, session, device_id, signer, mldsa, now())?;
    Ok(guard)
}

pub fn try_insert(
    guard: &mut TestGuard,
    session: &mut TestVaultSession,
    tenant: &[u8; UUID_LEN],
    who: &ActorId,
    tag: u8,
    at_unix_micros: i64,
) -> Result<ProvisionalInsertOutcome, DomainError> {
    guard.insert_provisional_sku(
        session,
        now(),
        &NewProvisionalSku {
            tenant_id: tenant,
            item_id: item(tag),
            actor_id: who,
            now_unix_micros: at_unix_micros,
            daily_quota: QUOTA,
        },
    )
}

pub fn sample_state(updated_at_micros: i64) -> TenantPresetState {
    TenantPresetState {
        preset_id: "SEMBAKO_GROSIR".to_string(),
        flags: StoredCapabilityFlags {
            uom_packaging: true,
            fractional_scale_qty: true,
            wholesale_price_tiers: true,
            split_and_credit_payments: true,
            returnable_containers: true,
            ppob_enabled: false,
            fulfillment_picking_slip: true,
            quick_sku_enabled: true,
        },
        ppob_profile_configured: false,
        cash_rounding_step_minor: 100,
        updated_at_micros,
    }
}
