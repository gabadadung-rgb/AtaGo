use std::fs;
use std::path::PathBuf;

use atago_neuro_core::{NeuroRoleKind, SessionEpochToken};
use atago_neuro_memory::{
    AppNeuroPaths, CashierMemoryStore, NeuroMemoryError, OwnerMemoryStore,
    SupplierPriceObservation, SupplierReceiptBinding, MAX_SUPPLIER_PRICE_HISTORY_LIST,
    NEURO_MEMORY_SCHEMA_VERSION, SUPPLIER_PRICE_HISTORY_RETENTION_MICROS, THIRTY_DAYS_MICROS,
};
use rusqlite::Connection;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let mut dir = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        dir.push(format!("atago_12b5b2_{tag}_{pid}_{nanos}"));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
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

fn seed_v2_owner_db(
    paths: &AppNeuroPaths,
    master_key: &[u8; 32],
    tenant: &[u8; 16],
    item_id: &[u8; 16],
) -> Result<(), Box<dyn std::error::Error>> {
    let conn = Connection::open(paths.owner_db())?;
    let hex = hex_key(master_key, "ATAGO_NEURO_OWNER_SQLCIPHER_V1");
    conn.execute_batch(&format!("PRAGMA key = \"x'{hex}'\";"))?;
    conn.execute_batch(
        "PRAGMA auto_vacuum = INCREMENTAL;
         PRAGMA journal_mode = WAL;
         CREATE TABLE neuro_meta (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL);
         INSERT INTO neuro_meta (key, value) VALUES ('schema_version', '2');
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
         );
         CREATE TABLE owner_deferred_vlm_inbox (
             tenant_id BLOB NOT NULL CHECK(length(tenant_id) = 16),
             queue_id BLOB NOT NULL CHECK(length(queue_id) = 16),
             epoch_session_gen INTEGER NOT NULL CHECK(epoch_session_gen >= 1),
             created_at_us INTEGER NOT NULL CHECK(created_at_us >= 0),
             request_blake3 BLOB NOT NULL CHECK(length(request_blake3) = 32),
             preview_digest BLOB NOT NULL CHECK(length(preview_digest) = 32),
             status TEXT NOT NULL CHECK(status IN ('QUEUED', 'READY_FOR_REVIEW', 'FAILED')),
             sealed_payload BLOB NOT NULL,
             result_blob BLOB,
             PRIMARY KEY (tenant_id, queue_id)
         );",
    )?;
    conn.execute(
        "INSERT INTO owner_alias_edges
         (tenant_id, alias_norm, alias_display, item_id, weight_bps, updated_epoch_gen)
         VALUES (?1, 'beras5', 'Beras 5kg', ?2, 9600, 1);",
        rusqlite::params![tenant.as_slice(), item_id.as_slice()],
    )?;
    Ok(())
}

#[test]
fn owner_store_upgrades_v2_to_v3_and_enforces_s3_receipts_and_bonus_guard(
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("v2_to_v3")?;
    let paths = AppNeuroPaths::from_canonical_app_dir(&tmp.0)?;
    let master_key = [0x6Bu8; 32];
    let tenant = [0x21u8; 16];
    let other_tenant = [0x99u8; 16];
    let location = [0x31u8; 16];
    let snapshot_hash = [0x41u8; 32];
    let item_id = [0x71u8; 16];
    let supplier_a = [0xA1u8; 16];
    let supplier_b = [0xB2u8; 16];

    seed_v2_owner_db(&paths, &master_key, &tenant, &item_id)?;

    let owner = OwnerMemoryStore::open_in_app_dir(&paths, &master_key, tenant)?;
    assert_eq!(owner.schema_version()?, 3);
    assert_eq!(owner.schema_version()?, NEURO_MEMORY_SCHEMA_VERSION);
    for tbl in [
        "owner_supplier_receipts",
        "owner_supplier_price_history",
        "owner_supplier_bonus_guards",
    ] {
        assert!(owner.has_table(tbl)?, "missing owner table {tbl}");
    }

    let cashier = CashierMemoryStore::open_in_app_dir(&paths, &master_key, tenant)?;
    for tbl in [
        "owner_supplier_receipts",
        "owner_supplier_price_history",
        "owner_supplier_bonus_guards",
    ] {
        assert!(!cashier.has_table(tbl)?, "cashier must not have {tbl}");
    }

    let owner_tok = SessionEpochToken::new(
        tenant,
        [0x01; 16],
        location,
        NeuroRoleKind::Owner,
        3,
        snapshot_hash,
    )?;
    let cashier_tok = SessionEpochToken::new(
        tenant,
        [0x02; 16],
        location,
        NeuroRoleKind::Cashier,
        3,
        snapshot_hash,
    )?;
    let foreign_tok = SessionEpochToken::new(
        other_tenant,
        [0x03; 16],
        location,
        NeuroRoleKind::Owner,
        3,
        snapshot_hash,
    )?;

    // Legacy v2 row preserved.
    let aliases = owner.list_aliases(&owner_tok)?;
    assert_eq!(aliases.len(), 1);
    assert_eq!(
        aliases.first().map(|a| a.alias_text.as_str()),
        Some("Beras 5kg")
    );

    // Role and tenant isolation.
    let ev_1 = [0x11u8; 16];
    let hash_1 = [0x55u8; 32];
    let hash_conflict = [0x66u8; 32];
    let binding = SupplierReceiptBinding {
        stock_in_event_id: ev_1,
        supplier_id: supplier_a,
        receipt_blake3: hash_1,
        recorded_at_us: 10_000,
    };
    assert_eq!(
        owner.bind_supplier_receipt(&cashier_tok, &binding),
        Err(NeuroMemoryError::RoleViolation)
    );
    assert_eq!(
        owner.bind_supplier_receipt(&foreign_tok, &binding),
        Err(NeuroMemoryError::TenantMismatch)
    );
    assert!(format!("{binding:?}").contains("[REDACTED]"));

    // Write-once idempotent receipt binding.
    owner.bind_supplier_receipt(&owner_tok, &binding)?;
    owner.bind_supplier_receipt(&owner_tok, &binding)?;
    assert_eq!(
        owner.get_supplier_receipt(&owner_tok, &ev_1)?,
        Some(binding)
    );
    let conflicting = SupplierReceiptBinding {
        receipt_blake3: hash_conflict,
        ..binding
    };
    assert_eq!(
        owner.bind_supplier_receipt(&owner_tok, &conflicting),
        Err(NeuroMemoryError::InvalidSupplierRecord)
    );
    let mut bad_binding = binding;
    bad_binding.receipt_blake3 = [0u8; 32];
    assert_eq!(
        owner.bind_supplier_receipt(&owner_tok, &bad_binding),
        Err(NeuroMemoryError::InvalidSupplierRecord)
    );

    // Price history & 30-day window comparison + self-exclusion.
    let day_us = 24_i64 * 60_i64 * 60_i64 * 1_000_000_i64;
    let as_of = 1_000 + THIRTY_DAYS_MICROS + 10_000;
    let ev_too_old = [0x12u8; 16];
    let ev_b_cheap = [0x13u8; 16];
    let ev_a_last = [0x14u8; 16];
    let ev_cur = [0x15u8; 16];

    let obs_list = [
        SupplierPriceObservation {
            stock_in_event_id: ev_too_old,
            item_id,
            supplier_id: supplier_a,
            cost_per_base_minor: 2_800,
            bonus_qty_scaled: 0,
            observed_at_us: 1_000,
        },
        SupplierPriceObservation {
            stock_in_event_id: ev_b_cheap,
            item_id,
            supplier_id: supplier_b,
            cost_per_base_minor: 2_950,
            bonus_qty_scaled: 0,
            observed_at_us: as_of - 5 * day_us,
        },
        SupplierPriceObservation {
            stock_in_event_id: ev_a_last,
            item_id,
            supplier_id: supplier_a,
            cost_per_base_minor: 3_000,
            bonus_qty_scaled: 20_000,
            observed_at_us: as_of - 3 * day_us,
        },
        SupplierPriceObservation {
            stock_in_event_id: ev_cur,
            item_id,
            supplier_id: supplier_a,
            cost_per_base_minor: 3_100,
            bonus_qty_scaled: 0,
            observed_at_us: as_of,
        },
    ];
    for obs in &obs_list {
        owner.record_supplier_price_observation(&owner_tok, obs)?;
    }
    // Idempotent replay.
    if let Some(last) = obs_list.last() {
        assert!(!format!("{last:?}").contains("3100"));
        owner.record_supplier_price_observation(&owner_tok, last)?;
    }

    let snap =
        owner.query_supplier_comparison(&owner_tok, &supplier_a, &item_id, as_of, Some(&ev_cur))?;
    assert_eq!(snap.last_same_supplier_cost_minor, Some(3_000));
    assert_eq!(snap.last_same_supplier_at_us, Some(as_of - 3 * day_us));
    assert_eq!(snap.cheapest_30d_any_supplier_minor, Some(2_950));
    assert_eq!(snap.cheapest_30d_supplier_id, Some(supplier_b));
    assert!(snap.had_prior_bonus_from_supplier);
    assert_eq!(snap.promo_dismissed_at_us, None);
    let snap_dbg = format!("{snap:?}");
    assert!(!snap_dbg.contains("3000"));
    assert!(!snap_dbg.contains("2950"));

    // Promo dismissal survives older out-of-order bonus replay, resets on newer bonus.
    owner.dismiss_supplier_bonus_guard(&owner_tok, &supplier_a, &item_id, as_of + 10)?;
    owner.record_supplier_price_observation(
        &owner_tok,
        &SupplierPriceObservation {
            stock_in_event_id: [0x16u8; 16],
            item_id,
            supplier_id: supplier_a,
            cost_per_base_minor: 3_050,
            bonus_qty_scaled: 10_000,
            observed_at_us: as_of + 5,
        },
    )?;
    let snap_dismissed =
        owner.query_supplier_comparison(&owner_tok, &supplier_a, &item_id, as_of + 15, None)?;
    assert_eq!(snap_dismissed.promo_dismissed_at_us, Some(as_of + 10));

    owner.record_supplier_price_observation(
        &owner_tok,
        &SupplierPriceObservation {
            stock_in_event_id: [0x17u8; 16],
            item_id,
            supplier_id: supplier_a,
            cost_per_base_minor: 3_050,
            bonus_qty_scaled: 10_000,
            observed_at_us: as_of + 20,
        },
    )?;
    let snap_reactivated =
        owner.query_supplier_comparison(&owner_tok, &supplier_a, &item_id, as_of + 25, None)?;
    assert_eq!(snap_reactivated.promo_dismissed_at_us, None);

    // Bounded history listing (0 -> empty, huge limit -> capped cleanly).
    assert!(owner
        .list_supplier_price_history(&owner_tok, &item_id, 0)?
        .is_empty());
    let listed = owner.list_supplier_price_history(
        &owner_tok,
        &item_id,
        MAX_SUPPLIER_PRICE_HISTORY_LIST + 50,
    )?;
    assert_eq!(listed.len(), 6);

    // Prune removes only price history strictly older than 365 days; BLAKE3 receipt proof stays.
    let prune_now = 1_000 + SUPPLIER_PRICE_HISTORY_RETENTION_MICROS + 1;
    let pruned = owner.prune_expired_supplier_price_history(&owner_tok, prune_now)?;
    assert_eq!(pruned, 1);
    assert_eq!(
        owner.get_supplier_receipt(&owner_tok, &ev_1)?,
        Some(binding)
    );
    let after_prune = owner.list_supplier_price_history(&owner_tok, &item_id, 20)?;
    assert_eq!(after_prune.len(), 5);
    assert!(after_prune
        .iter()
        .all(|o| o.stock_in_event_id != ev_too_old));

    // Tenant purge removes all 3 S3 tables for this tenant while leaving other data isolated.
    owner.purge_tenant(&owner_tok)?;
    assert_eq!(owner.get_supplier_receipt(&owner_tok, &ev_1)?, None);
    assert!(owner
        .list_supplier_price_history(&owner_tok, &item_id, 20)?
        .is_empty());
    let snap_purged =
        owner.query_supplier_comparison(&owner_tok, &supplier_a, &item_id, as_of + 25, None)?;
    assert_eq!(snap_purged.last_same_supplier_cost_minor, None);
    assert_eq!(snap_purged.cheapest_30d_any_supplier_minor, None);
    assert!(!snap_purged.had_prior_bonus_from_supplier);
    assert_eq!(snap_purged.promo_dismissed_at_us, None);
    Ok(())
}
