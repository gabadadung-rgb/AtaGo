//! AtaGO role-separated episodic memory, bounded DAG crystallizer, and Owner deferred VLM inbox
//! (`13A-gamma`, `13B-beta`, ADR-0172, ADR-0173).
//!
//! Enforces two physically separate SQLCipher files (`cashier` vs `owner`) and zero `usize`
//! fields inside `rkyv` archived DAG structs for cross-ARM/x86_64 portability.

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

pub mod alias_store;
pub mod crystallizer;
pub mod dag;
pub mod dag_codec;
pub mod deferred_queue;
pub mod error;
pub mod path_guard;
pub mod sqlcipher_store;
pub mod supplier_receipts;

pub use alias_store::{SupplierPrior, MAX_ALIAS_EDGES_PER_TENANT, MAX_SUPPLIER_PRIORS_PER_TENANT};
pub use crystallizer::{
    crystallize_cashier_rule, crystallize_owner_rule, evaluate_and_guard_cashier_rule,
    evaluate_and_guard_owner_rule, get_cashier_rule_meta, get_owner_rule_meta, DemoteReason,
    GuardEvalOutcome, ReplaySample, StoredDagRuleMeta, MAX_DAG_RULES_PER_TENANT,
};
pub use dag::{
    execute_bounded_dag, BoundedDagRule, DagEvalInput, DagEvalOutput, DagNode, DagOp, DagRowInput,
    DagRowOutput, DagRuleStatus, DAG_HALT, MAX_DAG_PATTERN_BYTES, MAX_DAG_REWRITE_BYTES,
};
pub use dag_codec::{
    decode_and_verify_dag_blob, encode_dag_blob, ArchivedDagRuleWire, ValidatedDagBlob,
    DAG_BLOB_FORMAT_VERSION, DAG_BLOB_HEADER_LEN, DAG_BLOB_MAGIC,
};
pub use deferred_queue::{
    DeferredVlmEntry, DeferredVlmStatus, DeferredVlmSummary, MAX_DEFERRED_VLM_ITEMS_PER_TENANT,
    MAX_DEFERRED_VLM_PAYLOAD_BYTES, MAX_DEFERRED_VLM_RESULT_BYTES,
};
pub use error::NeuroMemoryError;
pub use path_guard::{
    purge_neuro_store_files_safely, AppNeuroPaths, CASHIER_DB_FILENAME, OWNER_DB_FILENAME,
};
pub use sqlcipher_store::{
    ensure_distinct_role_paths, validate_db_path, verify_distinct_stores, CashierMemoryStore,
    OwnerMemoryStore, AUTO_VACUUM_INCREMENTAL_MODE, NEURO_MASTER_KEY_LEN, SECURE_DELETE_ON_MODE,
    TEMP_STORE_MEMORY_MODE,
};
pub use supplier_receipts::{
    SupplierComparisonSnapshot, SupplierPriceObservation, SupplierReceiptBinding,
    MAX_SUPPLIER_PRICE_HISTORY_LIST, SUPPLIER_PRICE_HISTORY_RETENTION_MICROS, THIRTY_DAYS_MICROS,
};

/// Schema version for the role-separated SQLCipher neuro memory stores (`12B-5 beta-2`, v3).
pub const NEURO_MEMORY_SCHEMA_VERSION: i64 = 3;
