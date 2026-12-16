//! Integration tests for SQLCipher `tender_sagas` persistence (Fase 12B-4 gamma4, D2).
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
    ED25519_SEED_LEN, HASH_LEN, MLDSA65_SEED_LEN, UUID_LEN, VAULT_DEK_LEN,
};
use atago_core::error::DomainError;
use atago_core::idle_lock::{LockState, MonotonicMicros};
use atago_core::ids::{ActorId, DeviceId, EventId, ItemId};
use atago_core::pos_m1::QTY_SCALE;
use atago_core::signer::{SoftwareEd25519ActorSigner, SoftwareMldsa65DeviceSigner};
use atago_core::vault_unlock::VaultSessionPort;
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::inspect_execute_sql;
use atago_vault_sql::tender_sagas::{
    StoredBillLine, StoredBillSnapshot, StoredTenderSagaLeg, TenderCompensationKind,
    TenderCompensationRecord, TenderLegStatus, TenderSagaRecord, TenderSagaStatus,
};
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "atago_tender_sagas_{tag}_{}_{seq}",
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
    fn unlocked(dek: [u8; VAULT_DEK_LEN]) -> Self {
        Self {
            dek,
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
        if self.locked {
            return Err(DomainError::VaultLocked);
        }
        Ok(f(&self.dek))
    }

    fn state(&mut self, _now: MonotonicMicros) -> LockState {
        if self.locked {
            LockState::Locked
        } else {
            LockState::Unlocked
        }
    }

    fn require_unlocked(&mut self, _now: MonotonicMicros) -> Result<(), DomainError> {
        if self.locked {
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

fn open_guard(
    path: &std::path::Path,
    session: &mut TestVaultSession,
    actor_tag: u8,
) -> Result<GuardedDb<SoftwareEd25519ActorSigner, SoftwareMldsa65DeviceSigner>, DomainError> {
    let device_id = DeviceId::from_bytes([0x10; UUID_LEN]);
    let actor = SoftwareEd25519ActorSigner::new(
        ActorId::from_bytes([actor_tag; UUID_LEN]),
        Zeroizing::new([actor_tag; ED25519_SEED_LEN]),
    );
    let mldsa =
        SoftwareMldsa65DeviceSigner::new(device_id, Zeroizing::new([0x33; MLDSA65_SEED_LEN]))?;
    GuardedDb::open(path, session, device_id, actor, mldsa, MonotonicMicros(100))
}

fn sample_record(
    tenant: [u8; UUID_LEN],
    saga_id: [u8; UUID_LEN],
    owner: ActorId,
    status: TenderSagaStatus,
    legs: Vec<StoredTenderSagaLeg>,
) -> TenderSagaRecord {
    TenderSagaRecord {
        tenant_id: tenant,
        saga_id,
        owner_actor_id: owner,
        status,
        bill_snapshot_digest: [0xAB; HASH_LEN],
        bill: StoredBillSnapshot {
            location_id: [0x20; UUID_LEN],
            price_book_code: "WALK_IN".to_owned(),
            customer_id: None,
            order_label: "Meja 1".to_owned(),
            tax_mode: "NONE".to_owned(),
            service_charge_bps: 0,
            service_charge_minor: 0,
            tax_bps: 0,
            tax_minor: 0,
            manual_discount_minor: 0,
            rounding_direction: "NONE".to_owned(),
            rounding_minor: 0,
            container_sales_minor: 0,
            container_deposit_minor: 0,
            net_payable_minor: 50_000,
            lines: vec![StoredBillLine {
                item_id: ItemId::from_bytes([0x81; UUID_LEN]),
                uom_code: "PCS".to_owned(),
                qty_scaled: 2 * QTY_SCALE,
                base_qty_scaled: 2 * QTY_SCALE,
                unit_price_minor: 25_000,
                line_subtotal_minor: 50_000,
                line_discount_minor: 0,
                line_net_minor: 50_000,
                serial_numbers: Vec::new(),
            }],
            containers: Vec::new(),
        },
        legs,
        sealed_sale_event_id: None,
        takeover_event_id: None,
        updated_at_micros: 1_765_800_000_000_000,
    }
}

#[test]
fn tender_sagas_roundtrip_actor_isolation_claimable_and_locked_fail_closed() -> TestResult {
    let dir = TempDirGuard::new("roundtrip")?;
    let db_path = dir.0.join("vault.db");
    let dek = [0x42; VAULT_DEK_LEN];
    let tenant = [0x01; UUID_LEN];
    let actor_a = ActorId::from_bytes([0xA1; UUID_LEN]);
    let actor_b = ActorId::from_bytes([0xB2; UUID_LEN]);
    let saga_draft_id = [0x51; UUID_LEN];
    let saga_ext_id = [0x52; UUID_LEN];

    let mut session = TestVaultSession::unlocked(dek);
    let mut guard = open_guard(&db_path, &mut session, 0xA1)?;

    let draft = sample_record(
        tenant,
        saga_draft_id,
        actor_a,
        TenderSagaStatus::DraftCart,
        Vec::new(),
    );
    guard.upsert_tender_saga(&mut session, MonotonicMicros(200), &draft)?;

    let ext_leg = StoredTenderSagaLeg {
        leg_id: [0x91; UUID_LEN],
        method_code: "EDC_DEBIT".to_owned(),
        amount_minor: 30_000,
        external_ref: "BCA:123456789012:APP001".to_owned(),
        status: TenderLegStatus::Captured,
        gateway_profile_id: None,
        gateway_channel: None,
        payment_instruction: None,
        expires_at_us: None,
        ecr_idempotency_key: None,
        va_invoice_authorized: false,
        compensation: Some(TenderCompensationRecord {
            kind: TenderCompensationKind::EdcVoid,
            reference: "VOID-99".to_owned(),
            recorded_at_micros: 1_765_800_100_000_000,
        }),
    };
    let mut with_ext = sample_record(
        tenant,
        saga_ext_id,
        actor_a,
        TenderSagaStatus::CollectingTenders,
        vec![ext_leg],
    );
    with_ext.takeover_event_id = Some(EventId::from_bytes([0xEE; UUID_LEN]));
    guard.upsert_tender_saga(&mut session, MonotonicMicros(210), &with_ext)?;

    // Discard uncommitted drafts removes `saga_draft_id` but preserves `saga_ext_id`.
    let removed = guard.discard_uncommitted_draft_sagas(
        &mut session,
        MonotonicMicros(220),
        &tenant,
        &actor_a,
    )?;
    assert_eq!(removed, 1);
    assert_eq!(guard.load_tender_saga_by_id(&tenant, &saga_draft_id)?, None);
    assert_eq!(
        guard.load_tender_saga_by_id(&tenant, &saga_ext_id)?,
        Some(with_ext.clone())
    );

    // Actor B sees no active saga of their own, but sees Actor A's external-leg saga as claimable.
    assert_eq!(guard.load_active_tender_saga(&tenant, &actor_b)?, None);
    let claimable = guard.list_claimable_tender_sagas(&tenant, &actor_b)?;
    assert_eq!(claimable, vec![with_ext]);

    // Locked session fails closed on every write & read.
    session.lock_on_shift_change();
    assert_eq!(
        guard.upsert_tender_saga(&mut session, MonotonicMicros(300), &draft),
        Err(DomainError::VaultLocked)
    );
    assert_eq!(
        guard.load_active_tender_saga(&tenant, &actor_a),
        Err(DomainError::VaultLocked)
    );
    Ok(())
}

#[test]
fn upgrade_pre_gamma4_vault_creates_tender_sagas_idempotently() -> TestResult {
    let dir = TempDirGuard::new("upgrade")?;
    let db_path = dir.0.join("legacy.db");
    let dek = [0x55; VAULT_DEK_LEN];
    let mut session = TestVaultSession::unlocked(dek);

    {
        let _guard = open_guard(&db_path, &mut session, 0xA1)?;
    }
    // Simulate a pre-gamma4 SQLCipher file by dropping `tender_sagas`, then reopening.
    inspect_execute_sql(&db_path, &dek, "DROP TABLE tender_sagas;")?;

    let mut reopened = open_guard(&db_path, &mut session, 0xA1)?;
    let tenant = [0x09; UUID_LEN];
    let actor = ActorId::from_bytes([0xA1; UUID_LEN]);
    let rec = sample_record(
        tenant,
        [0x77; UUID_LEN],
        actor,
        TenderSagaStatus::DraftCart,
        Vec::new(),
    );
    reopened.upsert_tender_saga(&mut session, MonotonicMicros(500), &rec)?;
    assert_eq!(
        reopened.load_active_tender_saga(&tenant, &actor)?,
        Some(rec)
    );
    Ok(())
}
