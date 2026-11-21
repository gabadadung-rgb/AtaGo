//! Shared helpers for Irisan 4E-2 tests: a real unlocked `VaultSession` over an in-memory PIN store.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use atago_core::argon2id::KdfParams;
use atago_core::constants::{
    IDLE_LOCK_TIMEOUT_SECS, KDF_MIN_M_COST_KIB, KDF_MIN_P_COST, KDF_MIN_T_COST, KDF_SECRET_LEN,
    MICROS_PER_SEC, UUID_LEN, VAULT_DEK_LEN, VAULT_ID_LEN,
};
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::payload::encode_payload;
use atago_core::pin_attempt_store::{PinAttemptStore, StoredPinState};
use atago_core::ports::{DeviceSecretPort, EntropyPort};
use atago_core::preimage::device_preimage;
use atago_core::vault_blob::{seal_vault, VaultBlob, VaultContext};
use atago_core::vault_gate::SubmitPinOutcome;
use atago_core::vault_unlock::VaultSession;
use atago_vault_sql::LocalDb;
use zeroize::Zeroizing;

pub const DEK: [u8; VAULT_DEK_LEN] = [0xD7; VAULT_DEK_LEN];
pub const PIN: &[u8] = b"135790";
pub const TIMEOUT_MICROS: u64 = IDLE_LOCK_TIMEOUT_SECS * MICROS_PER_SEC;
const BASE_MICROS: u64 = MICROS_PER_SEC;
const DEVICE_BYTE: u8 = 0x10;
const ACTOR_BYTE: u8 = 0x30;
const OCCURRED_AT_MICROS: i64 = 1_700_000_000_000_000;

/// Clock reading `offset` microseconds after the base time.
pub fn t(offset: u64) -> MonotonicMicros {
    MonotonicMicros(BASE_MICROS + offset)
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

struct TestEntropy(u8);

impl EntropyPort for TestEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        for byte in out.iter_mut() {
            self.0 = self.0.wrapping_add(3);
            *byte = self.0;
        }
        Ok(())
    }
}

pub struct Fixture {
    pub blob: VaultBlob,
    device_id: [u8; VAULT_ID_LEN],
    tenant_id: [u8; VAULT_ID_LEN],
}

pub fn fixture() -> Result<Fixture, DomainError> {
    let device_id = [0x10; VAULT_ID_LEN];
    let tenant_id = [0x20; VAULT_ID_LEN];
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

    /// Unlocks with the correct PIN at `now`.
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

    /// A session that a correct PIN has already opened at `t(0)`.
    pub fn unlocked_session(&self) -> Result<VaultSession<MemStore>, DomainError> {
        let mut session = self.new_session()?;
        assert_eq!(self.unlock(&mut session, t(0))?, SubmitPinOutcome::Unlocked);
        Ok(session)
    }
}

/// A valid device preimage: only `event_byte` and `prev` vary.
pub fn preimage(event_byte: u8, prev: &Hash32) -> Result<Vec<u8>, DomainError> {
    let payload = encode_payload(1, "sale", &ActorId::from_bytes([ACTOR_BYTE; UUID_LEN]))?;
    Ok(device_preimage(
        &DeviceId::from_bytes([DEVICE_BYTE; UUID_LEN]),
        &EventId::from_bytes([event_byte; UUID_LEN]),
        prev,
        OCCURRED_AT_MICROS,
        &payload,
    ))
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
            std::env::temp_dir().join(format!("atago_4e2_{tag}_{}_{seq}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        Self(path)
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Reads through a second connection that opens with the known test DEK.
pub fn count_rows(db: &TempDb, table: &str) -> String {
    let raw = LocalDb::open(&db.0, &DEK).unwrap();
    raw.query_optional_text(&format!("SELECT CAST(count(*) AS TEXT) FROM {table}"))
        .unwrap()
        .unwrap()
}

pub fn stored_head(db: &TempDb) -> Option<String> {
    let raw = LocalDb::open(&db.0, &DEK).unwrap();
    raw.query_optional_text("SELECT value FROM local_meta WHERE key = 'device_head'")
        .unwrap()
}

pub fn raw_execute(db: &TempDb, sql: &str) {
    LocalDb::open(&db.0, &DEK).unwrap().execute(sql).unwrap();
}
