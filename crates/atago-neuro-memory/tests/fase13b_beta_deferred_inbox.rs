use std::fs;
use std::path::PathBuf;

use atago_neuro_core::{NeuroRoleKind, SessionEpochToken};
use atago_neuro_memory::{
    purge_neuro_store_files_safely, AppNeuroPaths, CashierMemoryStore, DeferredVlmEntry,
    DeferredVlmStatus, NeuroMemoryError, OwnerMemoryStore, NEURO_MEMORY_SCHEMA_VERSION,
};
use rusqlite::Connection;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let mut dir = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        dir.push(format!("atago_13bb_{tag}_{pid}_{nanos}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hex_key(master: &[u8; 32], domain: &str) -> String {
    let derived = blake3::derive_key(domain, master);
    let mut out = String::with_capacity(64);
    for b in derived {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[test]
fn owner_store_upgrades_v1_to_v2_preserving_data_and_cashier_has_zero_deferred_table() {
    let tmp = TempDirGuard::new("v1_to_v2");
    let paths = AppNeuroPaths::from_canonical_app_dir(&tmp.0).expect("paths");
    let master_key = [0x5Au8; 32];
    let tenant = [0x22u8; 16];
    let location = [0x33u8; 16];
    let snapshot_hash = [0x44u8; 32];
    let item_id = [0x77u8; 16];

    // Seed a genuine v1-only Owner SQLCipher DB (without owner_deferred_vlm_inbox).
    {
        let conn = Connection::open(paths.owner_db()).expect("raw open");
        let hex = hex_key(&master_key, "ATAGO_NEURO_OWNER_SQLCIPHER_V1");
        conn.execute_batch(&format!("PRAGMA key = \"x'{hex}'\";"))
            .expect("pragma key");
        conn.execute_batch(
            "PRAGMA auto_vacuum = INCREMENTAL;
             PRAGMA journal_mode = WAL;
             CREATE TABLE neuro_meta (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL);
             INSERT INTO neuro_meta (key, value) VALUES ('schema_version', '1');
             CREATE TABLE owner_alias_edges (
                 tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
                 alias_norm TEXT NOT NULL,
                 alias_display TEXT NOT NULL,
                 item_id BLOB NOT NULL CHECK(length(item_id) = 16),
                 weight_bps INTEGER NOT NULL CHECK(weight_bps >= 0 AND weight_bps <= 10000),
                 updated_epoch_gen INTEGER NOT NULL CHECK(updated_epoch_gen >= 1),
                 PRIMARY KEY (tenant_id, alias_norm)
             );
             CREATE TABLE owner_supplier_priors (
                 tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
                 layout_signature BLOB NOT NULL CHECK(length(layout_signature) = 32),
                 supplier_label TEXT NOT NULL,
                 item_x_max INTEGER NOT NULL,
                 qty_x_min INTEGER NOT NULL,
                 qty_x_max INTEGER NOT NULL,
                 price_x_min INTEGER NOT NULL,
                 price_x_max INTEGER NOT NULL,
                 total_x_min INTEGER NOT NULL,
                 default_tax_bps INTEGER NOT NULL CHECK(default_tax_bps >= 0 AND default_tax_bps <= 10000),
                 updated_epoch_gen INTEGER NOT NULL CHECK(updated_epoch_gen >= 1),
                 PRIMARY KEY (tenant_id, layout_signature)
             );
             CREATE TABLE owner_dag_rules (
                 tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
                 rule_id BLOB NOT NULL CHECK(length(rule_id) = 16),
                 layout_signature BLOB NOT NULL CHECK(length(layout_signature) = 32),
                 status TEXT NOT NULL CHECK(status IN ('ACTIVE', 'SUSPECT')),
                 blob BLOB NOT NULL,
                 hit_count INTEGER NOT NULL DEFAULT 0 CHECK(hit_count >= 0),
                 miss_count INTEGER NOT NULL DEFAULT 0 CHECK(miss_count >= 0),
                 created_epoch_gen INTEGER NOT NULL CHECK(created_epoch_gen >= 1),
                 PRIMARY KEY (tenant_id, rule_id)
             );",
        )
        .expect("seed v1 schema");
        conn.execute(
            "INSERT INTO owner_alias_edges (tenant_id, alias_norm, alias_display, item_id, weight_bps, updated_epoch_gen)
             VALUES (?1, 'migor', 'Migor', ?2, 9500, 1);",
            rusqlite::params![tenant.as_slice(), item_id.as_slice()],
        )
        .expect("seed v1 alias");
    }

    // Reopen with OwnerMemoryStore -> idempotent upgrade to v2 keeping legacy alias intact.
    let owner = OwnerMemoryStore::open_in_app_dir(&paths, &master_key, tenant).expect("open v2");
    assert_eq!(
        owner.schema_version().expect("sv"),
        NEURO_MEMORY_SCHEMA_VERSION
    );
    assert!(owner
        .has_table("owner_deferred_vlm_inbox")
        .expect("has table"));

    let owner_tok = SessionEpochToken::new(
        tenant,
        [0x01; 16],
        location,
        NeuroRoleKind::Owner,
        2,
        snapshot_hash,
    )
    .expect("tok");
    let cashier_tok = SessionEpochToken::new(
        tenant,
        [0x02; 16],
        location,
        NeuroRoleKind::Cashier,
        2,
        snapshot_hash,
    )
    .expect("ctok");

    let aliases = owner.list_aliases(&owner_tok).expect("aliases");
    assert_eq!(aliases.len(), 1);
    assert_eq!(aliases[0].alias_text, "Migor");

    // Cashier store never creates owner_deferred_vlm_inbox.
    let cashier = CashierMemoryStore::open_in_app_dir(&paths, &master_key, tenant).expect("open c");
    assert!(!cashier
        .has_table("owner_deferred_vlm_inbox")
        .expect("no table"));

    // Enqueue, list, update status, reject Cashier token, and remove.
    let entry = DeferredVlmEntry {
        queue_id: [0x99u8; 16],
        epoch_session_gen: 2,
        created_at_us: 1_700_000_000_000_000,
        request_blake3: [0xAA; 32],
        preview_digest: [0xBB; 32],
        status: DeferredVlmStatus::Queued,
        sealed_payload: b"AEAD_CIPHERTEXT_BYTES".to_vec(),
        result_blob: None,
    };
    assert_eq!(
        owner.enqueue_deferred_vlm(&cashier_tok, &entry),
        Err(NeuroMemoryError::RoleViolation)
    );
    owner
        .enqueue_deferred_vlm(&owner_tok, &entry)
        .expect("enqueue");
    let list = owner
        .list_deferred_vlm_summaries(&owner_tok, 10)
        .expect("list");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].status, DeferredVlmStatus::Queued);
    assert!(!list[0].has_result);

    assert!(owner
        .mark_deferred_vlm_status(
            &owner_tok,
            &entry.queue_id,
            DeferredVlmStatus::ReadyForReview,
            Some(b"SEALED_DRAFT_RESULT"),
        )
        .expect("mark"));
    let loaded = owner
        .get_deferred_vlm_entry(&owner_tok, &entry.queue_id)
        .expect("get")
        .expect("some");
    assert_eq!(loaded.status, DeferredVlmStatus::ReadyForReview);
    assert_eq!(
        loaded.result_blob.as_deref(),
        Some(b"SEALED_DRAFT_RESULT".as_slice())
    );

    drop(owner);
    drop(cashier);

    // Physical PinWipe cleanup deletes both DB files and sidecars safely.
    purge_neuro_store_files_safely(&tmp.0);
    assert!(!paths.cashier_db().exists());
    assert!(!paths.owner_db().exists());
}
