//! Shared helpers for Irisan 4E-3 / 4E-3b integration tests.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use atago_core::argon2id::KdfParams;
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    ED25519_SEED_LEN, IDLE_LOCK_TIMEOUT_SECS, KDF_MIN_M_COST_KIB, KDF_MIN_P_COST, KDF_MIN_T_COST,
    KDF_SECRET_LEN, KEY_ACTOR_ID, MICROS_PER_SEC, MLDSA65_SEED_LEN, UUID_LEN, VAULT_DEK_LEN,
    VAULT_ID_LEN,
};
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::{ActorId, DeviceId, ItemId};
use atago_core::pin_attempt_store::{PinAttemptStore, StoredPinState};
use atago_core::ports::{DeviceSecretPort, EntropyPort};
use atago_core::signer::{
    SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner, SoftwareMldsa65DeviceSigner,
};
use atago_core::vault_blob::{seal_vault, VaultBlob, VaultContext};
use atago_core::vault_gate::SubmitPinOutcome;
use atago_core::vault_unlock::VaultSession;
use atago_vault_sql::{inspect_execute_sql, inspect_query_blob, inspect_query_text};
use zeroize::Zeroizing;

pub const DEK: [u8; VAULT_DEK_LEN] = [0xD7; VAULT_DEK_LEN];
pub const PIN: &[u8] = b"135790";
pub const TIMEOUT_MICROS: u64 = IDLE_LOCK_TIMEOUT_SECS * MICROS_PER_SEC;
pub const DEVICE_BYTE: u8 = 0x10;
pub const TENANT_BYTE: u8 = 0x20;
pub const ACTOR_BYTE: u8 = 0x30;
pub const APPROVER_BYTE: u8 = 0x40;
pub const OCCURRED_AT_MICROS: i64 = 1_700_000_000_000_000;
const BASE_MICROS: u64 = MICROS_PER_SEC;

pub fn t(offset: u64) -> MonotonicMicros {
    MonotonicMicros(BASE_MICROS + offset)
}

pub fn test_device_id() -> DeviceId {
    DeviceId::from_bytes([DEVICE_BYTE; UUID_LEN])
}

pub fn test_actor_id() -> ActorId {
    ActorId::from_bytes([ACTOR_BYTE; UUID_LEN])
}

pub fn test_approver_id() -> ActorId {
    ActorId::from_bytes([APPROVER_BYTE; UUID_LEN])
}

pub fn device_signer() -> SoftwareEd25519DeviceSigner {
    SoftwareEd25519DeviceSigner::new(test_device_id(), Zeroizing::new([0x51; ED25519_SEED_LEN]))
}

pub fn mldsa_signer() -> SoftwareMldsa65DeviceSigner {
    SoftwareMldsa65DeviceSigner::new(test_device_id(), Zeroizing::new([0x81; MLDSA65_SEED_LEN]))
        .unwrap()
}

pub fn actor_signer() -> SoftwareEd25519ActorSigner {
    SoftwareEd25519ActorSigner::new(test_actor_id(), Zeroizing::new([0x61; ED25519_SEED_LEN]))
}

pub fn approver_signer() -> SoftwareEd25519ActorSigner {
    SoftwareEd25519ActorSigner::new(test_approver_id(), Zeroizing::new([0x71; ED25519_SEED_LEN]))
}

pub fn sale_body_cbor(actor: &ActorId, total_minor: u64) -> Vec<u8> {
    encode(&CborValue::Map(vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor.as_bytes())),
        ("total_minor", CborValue::Uint(total_minor)),
    ]))
    .unwrap()
}

pub struct MemStore(pub StoredPinState);

impl PinAttemptStore for MemStore {
    fn load(&self) -> Result<StoredPinState, DomainError> {
        Ok(self.0)
    }
    fn persist(&mut self, failures: u8) -> Result<(), DomainError> {
        self.0 = StoredPinState::Provisioned { failures };
        Ok(())
    }
}

pub struct TestSecret;

impl DeviceSecretPort for TestSecret {
    fn device_secret(&self) -> Result<Zeroizing<[u8; KDF_SECRET_LEN]>, DomainError> {
        Ok(Zeroizing::new([0x5A; KDF_SECRET_LEN]))
    }
}

pub struct TestEntropy(pub u8);

impl EntropyPort for TestEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        for byte in out.iter_mut() {
            self.0 = self.0.wrapping_add(3);
            *byte = self.0;
        }
        Ok(())
    }
}

pub struct FailingEntropy;

impl EntropyPort for FailingEntropy {
    fn fill(&mut self, _out: &mut [u8]) -> Result<(), DomainError> {
        Err(DomainError::EntropyUnavailable)
    }
}

pub struct Fixture {
    pub blob: VaultBlob,
    device_id: [u8; VAULT_ID_LEN],
    tenant_id: [u8; VAULT_ID_LEN],
}

pub fn fixture() -> Result<Fixture, DomainError> {
    let device_id = [DEVICE_BYTE; VAULT_ID_LEN];
    let tenant_id = [TENANT_BYTE; VAULT_ID_LEN];
    let ctx = VaultContext {
        device_id: &device_id,
        tenant_id: &tenant_id,
    };
    let params = KdfParams::new(KDF_MIN_M_COST_KIB, KDF_MIN_T_COST, KDF_MIN_P_COST)?;
    let blob = seal_vault(&DEK, PIN, &ctx, params, &TestSecret, &mut TestEntropy(1))?;
    Ok(Fixture {
        blob,
        device_id,
        tenant_id,
    })
}

impl Fixture {
    pub fn new_session(&self) -> Result<VaultSession<MemStore>, DomainError> {
        VaultSession::open(
            MemStore(StoredPinState::NotProvisioned),
            IDLE_LOCK_TIMEOUT_SECS,
        )
    }

    pub fn unlock(
        &self,
        session: &mut VaultSession<MemStore>,
        now: MonotonicMicros,
    ) -> Result<SubmitPinOutcome, DomainError> {
        let ctx = VaultContext {
            device_id: &self.device_id,
            tenant_id: &self.tenant_id,
        };
        session.unlock_with_pin(self.blob.as_bytes(), PIN, &ctx, &TestSecret, now)
    }

    pub fn unlocked_session(&self) -> Result<VaultSession<MemStore>, DomainError> {
        let mut session = self.new_session()?;
        assert_eq!(self.unlock(&mut session, t(0))?, SubmitPinOutcome::Unlocked);
        Ok(session)
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub struct TempDb(pub PathBuf);

impl TempDb {
    pub fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("atago_4e3_{tag}_{}_{seq}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        Self(path)
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub fn count_rows(db: &TempDb, table: &str) -> String {
    inspect_query_text(
        &db.0,
        &DEK,
        &format!("SELECT CAST(count(*) AS TEXT) FROM {table}"),
    )
    .unwrap()
    .unwrap()
}

pub fn stored_head(db: &TempDb) -> Option<String> {
    inspect_query_text(
        &db.0,
        &DEK,
        "SELECT value FROM local_meta WHERE key = 'device_head'",
    )
    .unwrap()
}

pub fn stored_mldsa_blob(db: &TempDb) -> Option<String> {
    inspect_query_text(
        &db.0,
        &DEK,
        "SELECT value FROM local_meta WHERE key = 'mldsa65_seed_blob'",
    )
    .unwrap()
}

pub fn stored_envelope_cbor(db: &TempDb, event_byte: u8) -> Vec<u8> {
    let id_hex = hex(&[event_byte; UUID_LEN]);
    inspect_query_blob(
        &db.0,
        &DEK,
        &format!("SELECT cbor FROM local_events WHERE hex(event_id) = upper('{id_hex}')"),
    )
    .unwrap()
    .unwrap()
}

pub fn raw_execute(db: &TempDb, sql: &str) {
    inspect_execute_sql(&db.0, &DEK, sql).unwrap();
}

/// K2-gamma: the legacy `catalog_projection_cache` table must be absent and every item in the
/// `rkyv` catalog blob must match the cashier lookup API.
pub fn assert_blob_matches_cache(
    db: &TempDb,
    blob: &atago_vault_sql::snapshot::CatalogSnapshotBytes,
    lookup: impl Fn(&ItemId) -> Option<atago_vault_sql::projection::LocalCatalogCacheRow>,
) {
    let items = &blob.view().unwrap().items;
    assert_eq!(
        inspect_query_text(
            &db.0,
            &DEK,
            "SELECT CAST(count(*) AS TEXT) FROM sqlite_master \
             WHERE type = 'table' AND name = 'catalog_projection_cache'",
        )
        .unwrap()
        .as_deref(),
        Some("0")
    );
    for item in items.iter() {
        let row = lookup(&ItemId::from_bytes(item.item_id)).unwrap();
        assert_eq!(row.sku.as_deref(), item.sku.as_ref().map(|s| s.as_str()));
        assert_eq!(
            row.item_name.as_deref(),
            item.item_name.as_ref().map(|s| s.as_str())
        );
        assert_eq!(
            row.selling_price_minor,
            item.selling_price_minor.as_ref().map(|v| v.to_native())
        );
        assert_eq!(row.stock_qty_scaled, item.stock_qty_scaled.to_native());
        assert_eq!(row.oversell_flag, item.oversell_flag);
        assert_eq!(row.is_active, item.is_active);
    }
}
