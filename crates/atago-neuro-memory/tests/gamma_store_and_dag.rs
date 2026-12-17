//! Tests for 2-file SQLCipher role isolation, bounded DAG gas limits, and aligned `rkyv` codec.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use atago_neuro_core::constants::MAX_DAG_STEPS;
use atago_neuro_core::{ColumnBands, NeuroRoleKind, SessionEpochToken};
use atago_neuro_memory::{
    decode_and_verify_dag_blob, encode_dag_blob, ensure_distinct_role_paths, execute_bounded_dag,
    BoundedDagRule, CashierMemoryStore, DagEvalInput, DagNode, DagOp, DagRowInput,
    NeuroMemoryError, OwnerMemoryStore, SupplierPrior, AUTO_VACUUM_INCREMENTAL_MODE,
    DAG_BLOB_HEADER_LEN, DAG_HALT,
};

const TENANT: [u8; 16] = [0x11; 16];
const OTHER_TENANT: [u8; 16] = [0x22; 16];
const ACTOR: [u8; 16] = [0x33; 16];
const LOC: [u8; 16] = [0x44; 16];
const ITEM_BERAS: [u8; 16] = [0xA1; 16];
const RULE_ID: [u8; 16] = [0xD1; 16];
const SNAP: [u8; 32] = [0xAA; 32];
const SIG_SUPPLIER_A: [u8; 32] = [0x5A; 32];
const MASTER_KEY: [u8; 32] = [0x77; 32];
const WRONG_KEY: [u8; 32] = [0x88; 32];

fn unique_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("atago_neuro_13ag_{tag}_{nanos}"));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

#[test]
fn two_physical_sqlcipher_files_isolate_roles_auto_vacuum_and_keys() {
    let dir = unique_temp_dir("two_files");
    let cashier_path = dir.join("neuro_cashier.db");
    let owner_path = dir.join("neuro_owner.db");
    ensure_distinct_role_paths(&cashier_path, &owner_path).expect("distinct paths");
    assert_eq!(
        ensure_distinct_role_paths(&cashier_path, &cashier_path),
        Err(NeuroMemoryError::SamePathForbidden)
    );
    assert_eq!(
        CashierMemoryStore::open(&dir.join("../escape.db"), &MASTER_KEY, TENANT).err(),
        Some(NeuroMemoryError::InvalidPath)
    );

    let cashier_store =
        CashierMemoryStore::open(&cashier_path, &MASTER_KEY, TENANT).expect("open cashier store");
    // Owner file must never exist or be opened during cashier-only operations.
    assert!(cashier_path.exists());
    assert!(!owner_path.exists());
    assert_eq!(
        cashier_store.auto_vacuum_mode().expect("read auto_vacuum"),
        AUTO_VACUUM_INCREMENTAL_MODE
    );

    let cashier_token =
        SessionEpochToken::new(TENANT, ACTOR, LOC, NeuroRoleKind::Cashier, 1, SNAP).expect("tok");
    let owner_token =
        SessionEpochToken::new(TENANT, ACTOR, LOC, NeuroRoleKind::Owner, 2, SNAP).expect("tok");
    let foreign_token =
        SessionEpochToken::new(OTHER_TENANT, ACTOR, LOC, NeuroRoleKind::Cashier, 1, SNAP)
            .expect("tok");

    cashier_store
        .upsert_alias(&cashier_token, "brs rms", ITEM_BERAS, 9_500)
        .expect("cashier upsert");
    assert_eq!(
        cashier_store.upsert_alias(&owner_token, "x", ITEM_BERAS, 9_000),
        Err(NeuroMemoryError::RoleViolation)
    );
    assert_eq!(
        cashier_store.list_aliases(&foreign_token),
        Err(NeuroMemoryError::TenantMismatch)
    );
    assert_eq!(
        cashier_store
            .list_aliases(&cashier_token)
            .expect("list")
            .len(),
        1
    );
    drop(cashier_store);

    // SQLCipher file must contain no plaintext SQLite header and must reject wrong/cross-role key.
    let raw_bytes = std::fs::read(&cashier_path).expect("read db bytes");
    assert!(!raw_bytes.starts_with(b"SQLite format 3"));
    assert_eq!(
        CashierMemoryStore::open(&cashier_path, &WRONG_KEY, TENANT).err(),
        Some(NeuroMemoryError::DatabaseWrongKey)
    );
    assert_eq!(
        OwnerMemoryStore::open(&cashier_path, &MASTER_KEY, TENANT).err(),
        Some(NeuroMemoryError::DatabaseWrongKey)
    );

    let owner_store =
        OwnerMemoryStore::open(&owner_path, &MASTER_KEY, TENANT).expect("open owner store");
    assert_eq!(
        owner_store.auto_vacuum_mode().expect("owner auto_vacuum"),
        AUTO_VACUUM_INCREMENTAL_MODE
    );
    let prior = SupplierPrior {
        layout_signature: SIG_SUPPLIER_A,
        supplier_label: "Agen Sembako Maju".to_owned(),
        column_bands: ColumnBands {
            item_x_max: 4_000,
            qty_x_range: (4_000, 5_500),
            price_x_range: (5_500, 7_500),
            total_x_min: 7_500,
        },
        default_tax_bps: 1_100,
        updated_epoch_gen: 2,
    };
    owner_store
        .upsert_supplier_prior(&owner_token, &prior)
        .expect("upsert prior");
    assert_eq!(
        owner_store.lookup_supplier_prior(&cashier_token, &SIG_SUPPLIER_A),
        Err(NeuroMemoryError::RoleViolation)
    );
    let loaded = owner_store
        .lookup_supplier_prior(&owner_token, &SIG_SUPPLIER_A)
        .expect("lookup")
        .expect("present");
    assert_eq!(loaded.default_tax_bps, 1_100);
    assert!(!format!("{loaded:?}").contains("Agen Sembako Maju"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dag_rejects_cycles_empty_rewrite_oom_and_enforces_exact_4096_vs_4097_gas() {
    let cyclic = BoundedDagRule {
        rule_id: RULE_ID,
        layout_signature: SIG_SUPPLIER_A,
        max_steps: 100,
        nodes: vec![
            DagNode {
                op: DagOp::RequireAlgebraExact,
                next_on_match: 1,
                next_on_miss: DAG_HALT,
            },
            DagNode {
                op: DagOp::RequireAlgebraExact,
                next_on_match: 0,
                next_on_miss: DAG_HALT,
            },
        ],
    };
    assert_eq!(
        cyclic.validate(),
        Err(NeuroMemoryError::DagCycleOrBackwardJump)
    );

    let empty_find = BoundedDagRule {
        rule_id: RULE_ID,
        layout_signature: SIG_SUPPLIER_A,
        max_steps: 10,
        nodes: vec![DagNode {
            op: DagOp::RewriteToken {
                find: String::new(),
                replace: "x".to_owned(),
            },
            next_on_match: DAG_HALT,
            next_on_miss: DAG_HALT,
        }],
    };
    assert_eq!(
        empty_find.validate(),
        Err(NeuroMemoryError::InvalidDagStructure)
    );

    let expand_rule = BoundedDagRule {
        rule_id: RULE_ID,
        layout_signature: SIG_SUPPLIER_A,
        max_steps: 10,
        nodes: vec![DagNode {
            op: DagOp::RewriteToken {
                find: "a".to_owned(),
                replace: "01234567890123456789".to_owned(),
            },
            next_on_match: DAG_HALT,
            next_on_miss: DAG_HALT,
        }],
    };
    let expand_input = DagEvalInput {
        layout_signature: SIG_SUPPLIER_A,
        rows: vec![DagRowInput {
            x_center: 1_000,
            item_text: "aaaaaaaaaaaaaaaaaaaa".to_owned(),
            uom_text: None,
        }],
    };
    assert_eq!(
        execute_bounded_dag(&expand_rule, &expand_input),
        Err(NeuroMemoryError::RewriteOutputExceeded)
    );

    let mut nodes = Vec::with_capacity(64);
    for idx in 0u16..64 {
        let next = if idx == 63 { DAG_HALT } else { idx + 1 };
        let op = if idx == 0 {
            DagOp::MatchColumnBand {
                x_min: 0,
                x_max: 5_000,
            }
        } else {
            DagOp::RequireAlgebraExact
        };
        nodes.push(DagNode {
            op,
            next_on_match: next,
            next_on_miss: DAG_HALT,
        });
    }
    let rule = BoundedDagRule {
        rule_id: RULE_ID,
        layout_signature: SIG_SUPPLIER_A,
        max_steps: MAX_DAG_STEPS,
        nodes,
    };

    let rows_4096: Vec<DagRowInput> = (0..64)
        .map(|_| DagRowInput {
            x_center: 1_000,
            item_text: "beras".to_owned(),
            uom_text: None,
        })
        .collect();
    let ok_out = execute_bounded_dag(
        &rule,
        &DagEvalInput {
            layout_signature: SIG_SUPPLIER_A,
            rows: rows_4096.clone(),
        },
    )
    .expect("exact 4096 steps must succeed");
    assert_eq!(ok_out.steps_used, 4_096);

    let mut rows_4097 = rows_4096;
    rows_4097.push(DagRowInput {
        x_center: 9_000,
        item_text: "beras".to_owned(),
        uom_text: None,
    });
    assert_eq!(
        execute_bounded_dag(
            &rule,
            &DagEvalInput {
                layout_signature: SIG_SUPPLIER_A,
                rows: rows_4097,
            },
        ),
        Err(NeuroMemoryError::GasLimitExceeded)
    );
}

#[test]
fn dag_rkyv_codec_roundtrips_aligned_and_rejects_corruption_and_version_mismatch() {
    let rule = BoundedDagRule {
        rule_id: RULE_ID,
        layout_signature: SIG_SUPPLIER_A,
        max_steps: 256,
        nodes: vec![
            DagNode {
                op: DagOp::RewriteToken {
                    find: "rms".to_owned(),
                    replace: "Ramos".to_owned(),
                },
                next_on_match: 1,
                next_on_miss: 1,
            },
            DagNode {
                op: DagOp::EmitDefaultUom {
                    uom_code: "SAK".to_owned(),
                },
                next_on_match: DAG_HALT,
                next_on_miss: DAG_HALT,
            },
        ],
    };

    let encoded = encode_dag_blob(&rule).expect("encode ok");
    assert!(encoded.len() > DAG_BLOB_HEADER_LEN);
    let decoded = decode_and_verify_dag_blob(&encoded).expect("decode aligned ok");
    assert_eq!(decoded.to_rule().expect("to_rule"), rule);
    assert_eq!(decoded.view().expect("zero-copy view").rule_id, RULE_ID);

    let mut tampered = encoded.clone();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0x01;
    assert_eq!(
        decode_and_verify_dag_blob(&tampered).err(),
        Some(NeuroMemoryError::BlobCorrupt)
    );

    let mut bad_ver = encoded.clone();
    bad_ver[4] = 99;
    assert_eq!(
        decode_and_verify_dag_blob(&bad_ver).err(),
        Some(NeuroMemoryError::UnsupportedBlobVersion)
    );

    assert_eq!(
        decode_and_verify_dag_blob(&encoded[..10]).err(),
        Some(NeuroMemoryError::BlobCorrupt)
    );
}
