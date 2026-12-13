//! Integration tests for SQLCipher `parked_carts` (Fase 12B-3I-alpha, D3).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::fallible_impl_from
)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use atago_core::constants::{
    ED25519_SEED_LEN, MICROS_PER_SEC, MLDSA65_SEED_LEN, UUID_LEN, VAULT_DEK_LEN,
};
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ids::{ActorId, DeviceId, ItemId};
use atago_core::pos_m1::QTY_SCALE;
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareMldsa65DeviceSigner};
use atago_core::vault_unlock::VaultSessionPort;
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::inspect_execute_sql;
use atago_vault_sql::parked_carts::{
    AutoIdleCartInput, ManualParkedCartInput, ParkedCartLine, ParkedCartSlotKind,
    AUTO_IDLE_CART_ID, MAX_MANUAL_PARKED_CARTS,
};
use zeroize::Zeroizing;

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "atago_parked_carts_{tag}_{}_{seq}",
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

struct TestVaultSession {
    dek: [u8; VAULT_DEK_LEN],
    locked: bool,
    wipe_pending: bool,
}

impl TestVaultSession {
    fn unlocked(dek_byte: u8) -> Self {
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

#[test]
fn parked_carts_isolates_tenant_and_actor_and_enforces_manual_cap(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("isolation")?;
    let db_path = dir.0.join("vault.db");
    let tenant_a = [0x11; UUID_LEN];
    let tenant_b = [0x22; UUID_LEN];
    let device_id = DeviceId::from_bytes([0x01; UUID_LEN]);
    let actor_a = ActorId::from_bytes([0xA1; UUID_LEN]);
    let actor_b = ActorId::from_bytes([0xB2; UUID_LEN]);
    let item_1 = ItemId::from_bytes([0x71; UUID_LEN]);
    let now = MonotonicMicros(MICROS_PER_SEC);

    let mut session = TestVaultSession::unlocked(0x55);
    let actor = SoftwareEd25519ActorSigner::new(actor_a, Zeroizing::new([0x31; ED25519_SEED_LEN]));
    let mldsa =
        SoftwareMldsa65DeviceSigner::new(device_id, Zeroizing::new([0x41; MLDSA65_SEED_LEN]))?;
    let mut guard = GuardedDb::open(&db_path, &mut session, device_id, actor, mldsa, now)?;

    let lines = vec![ParkedCartLine {
        item_id: item_1,
        qty_scaled: 2 * QTY_SCALE,
    }];
    guard.save_auto_idle_cart(
        &mut session,
        now,
        &AutoIdleCartInput {
            tenant_id: &tenant_a,
            actor_id: &actor_a,
            lines: &lines,
            updated_at_micros: 1_700_000_000_000,
        },
    )?;

    let stored = guard
        .load_auto_idle_cart(&tenant_a, &actor_a)?
        .ok_or("auto_idle cart for actor_a must exist")?;
    assert_eq!(stored.cart_id, AUTO_IDLE_CART_ID);
    assert_eq!(stored.slot_kind, ParkedCartSlotKind::AutoIdle);
    assert_eq!(stored.lines, lines);

    assert!(guard.load_auto_idle_cart(&tenant_a, &actor_b)?.is_none());
    assert!(guard.load_auto_idle_cart(&tenant_b, &actor_a)?.is_none());

    for idx in 1..=MAX_MANUAL_PARKED_CARTS {
        let mut cart_id = [0u8; UUID_LEN];
        let tag = u8::try_from(idx)?;
        if let Some(first) = cart_id.first_mut() {
            *first = tag;
        }
        guard.save_manual_parked_cart(
            &mut session,
            now,
            &ManualParkedCartInput {
                tenant_id: &tenant_a,
                actor_id: &actor_a,
                cart_id,
                label: &format!("Meja {idx}"),
                lines: &lines,
                updated_at_micros: 1_700_000_000_000 + i64::from(tag),
            },
        )?;
    }

    assert_eq!(
        guard.list_manual_parked_carts(&tenant_a, &actor_a)?.len(),
        MAX_MANUAL_PARKED_CARTS
    );
    assert!(guard
        .list_manual_parked_carts(&tenant_a, &actor_b)?
        .is_empty());

    let overflow = guard.save_manual_parked_cart(
        &mut session,
        now,
        &ManualParkedCartInput {
            tenant_id: &tenant_a,
            actor_id: &actor_a,
            cart_id: [0xEE; UUID_LEN],
            label: "Meja 17",
            lines: &lines,
            updated_at_micros: 1_700_000_000_999,
        },
    );
    assert!(overflow.is_err());

    let mut first_id = [0u8; UUID_LEN];
    if let Some(first) = first_id.first_mut() {
        *first = 1;
    }
    let taken = guard.take_manual_parked_cart(&mut session, now, &tenant_a, &actor_a, &first_id)?;
    assert!(taken.is_some());
    assert_eq!(
        guard.list_manual_parked_carts(&tenant_a, &actor_a)?.len(),
        MAX_MANUAL_PARKED_CARTS - 1
    );

    // Locked session fails closed and purges DB handle.
    session.locked = true;
    let locked_write = guard.save_auto_idle_cart(
        &mut session,
        now,
        &AutoIdleCartInput {
            tenant_id: &tenant_a,
            actor_id: &actor_a,
            lines: &lines,
            updated_at_micros: 1_700_000_002_000,
        },
    );
    assert_eq!(locked_write, Err(DomainError::VaultLocked));
    assert!(!guard.is_open());
    Ok(())
}

#[test]
fn parked_carts_upgrades_legacy_sqlcipher_file_idempotently(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("upgrade")?;
    let db_path = dir.0.join("vault.db");
    let tenant_id = [0x12; UUID_LEN];
    let device_id = DeviceId::from_bytes([0x02; UUID_LEN]);
    let actor_id = ActorId::from_bytes([0xA2; UUID_LEN]);
    let item_id = ItemId::from_bytes([0x72; UUID_LEN]);
    let now = MonotonicMicros(MICROS_PER_SEC);
    let dek = [0x66; VAULT_DEK_LEN];

    let mut session = TestVaultSession::unlocked(0x66);
    {
        let actor =
            SoftwareEd25519ActorSigner::new(actor_id, Zeroizing::new([0x32; ED25519_SEED_LEN]));
        let mldsa =
            SoftwareMldsa65DeviceSigner::new(device_id, Zeroizing::new([0x42; MLDSA65_SEED_LEN]))?;
        let _guard = GuardedDb::open(&db_path, &mut session, device_id, actor, mldsa, now)?;
    }

    // Simulate a pre-3I SQLCipher file that predates the `parked_carts` table.
    inspect_execute_sql(&db_path, &dek, "DROP TABLE IF EXISTS parked_carts;")?;

    let actor = SoftwareEd25519ActorSigner::new(actor_id, Zeroizing::new([0x32; ED25519_SEED_LEN]));
    let mldsa =
        SoftwareMldsa65DeviceSigner::new(device_id, Zeroizing::new([0x42; MLDSA65_SEED_LEN]))?;
    let mut guard = GuardedDb::open(&db_path, &mut session, device_id, actor, mldsa, now)?;
    let lines = vec![ParkedCartLine {
        item_id,
        qty_scaled: QTY_SCALE,
    }];
    guard.save_auto_idle_cart(
        &mut session,
        now,
        &AutoIdleCartInput {
            tenant_id: &tenant_id,
            actor_id: &actor_id,
            lines: &lines,
            updated_at_micros: 1_700_000_001_000,
        },
    )?;
    let restored = guard.load_auto_idle_cart(&tenant_id, &actor_id)?;
    assert_eq!(restored.map(|c| c.lines), Some(lines));
    Ok(())
}
