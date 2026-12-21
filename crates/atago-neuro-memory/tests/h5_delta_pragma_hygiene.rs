//! Integration tests for `H5-delta` SQLCipher PRAGMA hygiene in `atago-neuro-memory` (`E-03`).

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use atago_neuro_core::{NeuroRoleKind, SessionEpochToken};
use atago_neuro_memory::{
    CashierMemoryStore, OwnerMemoryStore, AUTO_VACUUM_INCREMENTAL_MODE, SECURE_DELETE_ON_MODE,
    TEMP_STORE_MEMORY_MODE,
};

const TENANT: [u8; 16] = [0x11; 16];
const ACTOR: [u8; 16] = [0x22; 16];
const LOC: [u8; 16] = [0x33; 16];
const ITEM: [u8; 16] = [0x44; 16];
const SNAP: [u8; 32] = [0xAA; 32];
const MASTER_KEY: [u8; 32] = [0x77; 32];

fn unique_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("atago_neuro_h5d_{tag}_{nanos}"));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

#[test]
fn cashier_and_owner_stores_enforce_secure_delete_temp_store_and_checkpoint_truncate() {
    let dir = unique_temp_dir("pragmas");
    let cashier_path = dir.join("neuro_cashier.db");
    let owner_path = dir.join("neuro_owner.db");
    let cashier_wal = dir.join("neuro_cashier.db-wal");
    let owner_wal = dir.join("neuro_owner.db-wal");

    let cashier = CashierMemoryStore::open(&cashier_path, &MASTER_KEY, TENANT).expect("cashier");
    let owner = OwnerMemoryStore::open(&owner_path, &MASTER_KEY, TENANT).expect("owner");

    assert_eq!(
        cashier.auto_vacuum_mode().expect("c auto_vacuum"),
        AUTO_VACUUM_INCREMENTAL_MODE
    );
    assert_eq!(
        cashier.secure_delete_mode().expect("c secure_delete"),
        SECURE_DELETE_ON_MODE
    );
    assert_eq!(
        cashier.temp_store_mode().expect("c temp_store"),
        TEMP_STORE_MEMORY_MODE
    );
    assert_eq!(
        owner.secure_delete_mode().expect("o secure_delete"),
        SECURE_DELETE_ON_MODE
    );
    assert_eq!(
        owner.temp_store_mode().expect("o temp_store"),
        TEMP_STORE_MEMORY_MODE
    );

    let cashier_tok =
        SessionEpochToken::new(TENANT, ACTOR, LOC, NeuroRoleKind::Cashier, 1, SNAP).expect("ct");
    let owner_tok =
        SessionEpochToken::new(TENANT, ACTOR, LOC, NeuroRoleKind::Owner, 1, SNAP).expect("ot");

    for idx in 0..20_u32 {
        cashier
            .upsert_alias(&cashier_tok, &format!("alias-{idx}"), ITEM, 9_000)
            .expect("c upsert");
        owner
            .upsert_alias(&owner_tok, &format!("o-alias-{idx}"), ITEM, 9_000)
            .expect("o upsert");
    }
    cashier.checkpoint_truncate().expect("c checkpoint");
    owner.checkpoint_truncate().expect("o checkpoint");

    let c_wal_len = std::fs::metadata(&cashier_wal).map_or(0, |m| m.len());
    let o_wal_len = std::fs::metadata(&owner_wal).map_or(0, |m| m.len());
    assert_eq!(c_wal_len, 0, "cashier -wal must be truncated to 0 bytes");
    assert_eq!(o_wal_len, 0, "owner -wal must be truncated to 0 bytes");

    let _ = std::fs::remove_dir_all(&dir);
}
