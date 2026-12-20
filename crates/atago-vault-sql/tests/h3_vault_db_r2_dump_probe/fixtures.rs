//! Isolated SQLCipher fixtures and unique temporary DB handles for H3-gamma probe tests.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use atago_core::argon2id::KdfParams;
use atago_core::catalog_lww::{
    encode_catalog_item_upsert_payload, CatalogItemUpsertSpec, CATALOG_SCHEMA_VERSION,
    EVENT_TYPE_CATALOG_ITEM_UPSERT,
};
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    ED25519_SEED_LEN, IDLE_LOCK_TIMEOUT_SECS, KDF_MIN_M_COST_KIB, KDF_MIN_P_COST, KDF_MIN_T_COST,
    KDF_SECRET_LEN, KEY_BODY, MICROS_PER_SEC, MLDSA65_SEED_LEN, UUID_LEN, VAULT_DEK_LEN,
    VAULT_ID_LEN,
};
use atago_core::error::DomainError;
use atago_core::idle_lock::MonotonicMicros;
use atago_core::ids::{ActorId, DeviceId, EventId, ItemId};
use atago_core::pin_attempt_store::{PinAttemptStore, StoredPinState};
use atago_core::ports::{DeviceSecretPort, EntropyPort};
use atago_core::pos_m1::{
    encode_sale_body, SaleItemLine, SaleJournalIds, SaleSpec, EVENT_TYPE_SALE,
    POS_M1_SCHEMA_VERSION, QTY_SCALE,
};
use atago_core::signer::{
    ActorSignerPort, DeviceMldsaSignerPort, SoftwareEd25519ActorSigner,
    SoftwareEd25519DeviceSigner, SoftwareMldsa65DeviceSigner,
};
use atago_core::vault_blob::{seal_vault, VaultContext};
use atago_core::vault_gate::SubmitPinOutcome;
use atago_core::vault_unlock::VaultSession;
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::projection::CatalogCacheSnapshotItem;
use atago_vault_sql::record::SignedRecordInput;
use atago_vault_sql::schema::CREATE_OWNER_SNAPSHOT_BLOB;
use atago_vault_sql::snapshot::{write_owner_snapshot_for_test, OwnerCostRecord, OwnerSnapshot};
use rusqlite::Connection;
use zeroize::Zeroizing;

use crate::support::COST_SENTINEL_MINOR;

pub const DEK_MAIN: [u8; VAULT_DEK_LEN] = [0xD7; VAULT_DEK_LEN];
pub const DEK_OWNER: [u8; VAULT_DEK_LEN] = [0xE9; VAULT_DEK_LEN];
const TEST_PIN: &[u8] = b"135790";
const OCCURRED_AT_MICROS: i64 = 1_700_000_000_000_000;
const BASE_MICROS: u64 = MICROS_PER_SEC;
const DEVICE_BYTE: u8 = 0x10;
const TENANT_BYTE: u8 = 0x20;
const ACTOR_BYTE: u8 = 0x30;
const OWNER_MARGIN_SENTINEL: i64 = 1_234_567;
const OWNER_PAYOUT_SENTINEL: i64 = 555_000;

pub struct UniqueTempDb {
    pub path: PathBuf,
}

impl UniqueTempDb {
    pub fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("atago_h3g_{tag}_{}_{seq}.db", std::process::id()));
        remove_db_and_sidecars(&path);
        Self { path }
    }
}

impl Drop for UniqueTempDb {
    fn drop(&mut self) {
        remove_db_and_sidecars(&self.path);
    }
}

fn remove_db_and_sidecars(path: &Path) {
    let base = path.to_string_lossy();
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let _ = std::fs::remove_file(format!("{base}{suffix}"));
    }
}

fn build_pragma_key(dek: &[u8; VAULT_DEK_LEN]) -> Zeroizing<String> {
    const HEX: [u8; 16] = *b"0123456789abcdef";
    let mut pragma = Zeroizing::new(String::with_capacity(18 + VAULT_DEK_LEN * 2));
    pragma.push_str("PRAGMA key = \"x'");
    for byte in dek {
        if let Some(hi) = HEX.get(usize::from(byte >> 4)) {
            pragma.push(char::from(*hi));
        }
        if let Some(lo) = HEX.get(usize::from(byte & 0x0f)) {
            pragma.push(char::from(*lo));
        }
    }
    pragma.push_str("'\";");
    pragma
}

pub fn open_sqlcipher_conn(
    path: &Path,
    dek: &[u8; VAULT_DEK_LEN],
) -> Result<Connection, rusqlite::Error> {
    let conn = Connection::open(path)?;
    let pragma = build_pragma_key(dek);
    conn.execute_batch(pragma.as_str())?;
    Ok(conn)
}

pub fn open_in_memory_sqlite() -> Result<Connection, rusqlite::Error> {
    Connection::open_in_memory()
}

struct MemStore(StoredPinState);

impl PinAttemptStore for MemStore {
    fn load(&self) -> Result<StoredPinState, DomainError> {
        Ok(self.0)
    }

    fn persist(&mut self, failures: u8) -> Result<(), DomainError> {
        self.0 = StoredPinState::Provisioned { failures };
        Ok(())
    }
}

struct TestSecret;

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

fn t(offset: u64) -> MonotonicMicros {
    MonotonicMicros(BASE_MICROS + offset)
}

fn unlocked_session() -> Result<VaultSession<MemStore>, String> {
    let ctx = VaultContext {
        device_id: &[DEVICE_BYTE; VAULT_ID_LEN],
        tenant_id: &[TENANT_BYTE; VAULT_ID_LEN],
    };
    let params = KdfParams::new(KDF_MIN_M_COST_KIB, KDF_MIN_T_COST, KDF_MIN_P_COST)
        .map_err(|e| format!("{e:?}"))?;
    let blob = seal_vault(
        &DEK_MAIN,
        TEST_PIN,
        &ctx,
        params,
        &TestSecret,
        &mut TestEntropy(1),
    )
    .map_err(|e| format!("{e:?}"))?;
    let mut session = VaultSession::open(
        MemStore(StoredPinState::NotProvisioned),
        IDLE_LOCK_TIMEOUT_SECS,
    )
    .map_err(|e| format!("{e:?}"))?;
    let outcome = session
        .unlock_with_pin(blob.as_bytes(), TEST_PIN, &ctx, &TestSecret, t(0))
        .map_err(|e| format!("{e:?}"))?;
    if outcome != SubmitPinOutcome::Unlocked {
        return Err(format!("unexpected unlock outcome: {outcome:?}"));
    }
    Ok(session)
}

fn body_from_payload(payload: &[u8]) -> Result<Vec<u8>, String> {
    let root = decode_deterministic(payload).map_err(|e| format!("{e:?}"))?;
    let CborValue::Map(entries) = root else {
        return Err("expected CBOR map payload".to_owned());
    };
    let body = entries
        .iter()
        .find_map(|(k, v)| (*k == KEY_BODY).then_some(v))
        .ok_or_else(|| "missing body key in payload".to_owned())?;
    encode(body).map_err(|e| format!("{e:?}"))
}

fn record_catalog_upsert<A: ActorSignerPort, M: DeviceMldsaSignerPort>(
    gdb: &mut GuardedDb<A, M>,
    session: &mut VaultSession<MemStore>,
    dev: &SoftwareEd25519DeviceSigner,
    entropy: &mut TestEntropy,
    window: CertValidityWindow,
    item_id: ItemId,
) -> Result<(), String> {
    let upsert_payload = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: ActorId::from_bytes([ACTOR_BYTE; UUID_LEN]),
        item_id,
        sku: Some("BERAS-5KG".to_owned()),
        item_name: Some("Beras Premium 5kg".to_owned()),
        selling_price_minor: Some(72_000),
        cost_price_minor: None,
        payout_minor: None,
        is_active: Some(true),
    })
    .map_err(|e| format!("{e:?}"))?;
    let upsert_body = body_from_payload(&upsert_payload)?;
    gdb.record(
        session,
        dev,
        entropy,
        t(1),
        &SignedRecordInput {
            event_id: EventId::from_bytes([0x40; UUID_LEN]),
            schema: CATALOG_SCHEMA_VERSION,
            event_type: EVENT_TYPE_CATALOG_ITEM_UPSERT,
            body_cbor: &upsert_body,
            occurred_at_micros: OCCURRED_AT_MICROS,
            cert_validity: window,
            step_up: None,
        },
    )
    .map_err(|e| format!("{e:?}"))?;
    Ok(())
}

fn record_sale_event<A: ActorSignerPort, M: DeviceMldsaSignerPort>(
    gdb: &mut GuardedDb<A, M>,
    session: &mut VaultSession<MemStore>,
    dev: &SoftwareEd25519DeviceSigner,
    entropy: &mut TestEntropy,
    window: CertValidityWindow,
    item_id: ItemId,
) -> Result<(), String> {
    let line = SaleItemLine::from_qty_and_price(item_id, QTY_SCALE, 72_000)
        .map_err(|e| format!("{e:?}"))?;
    let sale_body = encode_sale_body(&SaleSpec {
        actor_id: ActorId::from_bytes([ACTOR_BYTE; UUID_LEN]),
        items: vec![line],
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: [0xD1; UUID_LEN],
            credit_sales_entry_id: [0xD2; UUID_LEN],
        },
    })
    .map_err(|e| format!("{e:?}"))?;
    gdb.record(
        session,
        dev,
        entropy,
        t(2),
        &SignedRecordInput {
            event_id: EventId::from_bytes([0x41; UUID_LEN]),
            schema: POS_M1_SCHEMA_VERSION,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &sale_body,
            occurred_at_micros: OCCURRED_AT_MICROS + 1_000,
            cert_validity: window,
            step_up: None,
        },
    )
    .map_err(|e| format!("{e:?}"))?;
    Ok(())
}

fn record_cashier_events<A: ActorSignerPort, M: DeviceMldsaSignerPort>(
    gdb: &mut GuardedDb<A, M>,
    session: &mut VaultSession<MemStore>,
) -> Result<(), String> {
    let dev = SoftwareEd25519DeviceSigner::new(
        DeviceId::from_bytes([DEVICE_BYTE; UUID_LEN]),
        Zeroizing::new([0x51; ED25519_SEED_LEN]),
    );
    let mut entropy = TestEntropy(11);
    let window = CertValidityWindow::new(0, OCCURRED_AT_MICROS + 100_000_000)
        .map_err(|e| format!("{e:?}"))?;
    let item_id = ItemId::from_bytes([0x11; UUID_LEN]);
    record_catalog_upsert(gdb, session, &dev, &mut entropy, window, item_id)?;
    record_sale_event(gdb, session, &dev, &mut entropy, window, item_id)?;
    Ok(())
}

pub fn build_cashier_vault_db(tag: &str) -> Result<UniqueTempDb, String> {
    let tmp = UniqueTempDb::new(tag);
    let mut session = unlocked_session()?;
    let device_id = DeviceId::from_bytes([DEVICE_BYTE; UUID_LEN]);
    let actor = SoftwareEd25519ActorSigner::new(
        ActorId::from_bytes([ACTOR_BYTE; UUID_LEN]),
        Zeroizing::new([0x61; ED25519_SEED_LEN]),
    );
    let mldsa =
        SoftwareMldsa65DeviceSigner::new(device_id, Zeroizing::new([0x81; MLDSA65_SEED_LEN]))
            .map_err(|e| format!("{e:?}"))?;
    let mut gdb = GuardedDb::open(&tmp.path, &mut session, device_id, actor, mldsa, t(0))
        .map_err(|e| format!("{e:?}"))?;
    record_cashier_events(&mut gdb, &mut session)?;
    let catalog = [CatalogCacheSnapshotItem {
        item_id: ItemId::from_bytes([0x11; UUID_LEN]),
        sku: Some("BERAS-5KG".to_owned()),
        item_name: Some("Beras Premium 5kg".to_owned()),
        selling_price_minor: Some(72_000),
        stock_qty_scaled: i64::try_from(QTY_SCALE).map_err(|e| format!("{e}"))?,
        is_active: true,
    }];
    gdb.rebuild_projection_cache(&mut session, t(3), &catalog, &BTreeSet::new())
        .map_err(|e| format!("{e:?}"))?;
    Ok(tmp)
}

pub fn build_owner_encrypted_db(tag: &str) -> Result<UniqueTempDb, String> {
    let tmp = UniqueTempDb::new(tag);
    let conn = open_sqlcipher_conn(&tmp.path, &DEK_OWNER).map_err(|e| format!("{e}"))?;
    conn.execute_batch(CREATE_OWNER_SNAPSHOT_BLOB)
        .map_err(|e| format!("{e}"))?;
    let snapshot = OwnerSnapshot {
        items: vec![OwnerCostRecord {
            item_id: [0x11; 16],
            cost_price_minor: Some(COST_SENTINEL_MINOR),
            selling_price_minor: Some(72_000),
            margin_minor: Some(OWNER_MARGIN_SENTINEL),
            payout_minor: OWNER_PAYOUT_SENTINEL,
            cost_hlc_us: OCCURRED_AT_MICROS,
        }],
    };
    write_owner_snapshot_for_test(&conn, &snapshot).map_err(|e| format!("{e:?}"))?;
    Ok(tmp)
}
