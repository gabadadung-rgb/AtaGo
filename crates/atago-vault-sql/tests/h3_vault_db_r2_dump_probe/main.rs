//! In-memory R2 Zero-HPP dump probe for `vault.db` (`H3-gamma`).
//!
//! No plaintext dump files are ever written to disk; all SQLCipher scanning happens in RAM.
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing
)]

#[path = "../support/mod.rs"]
mod support;

mod drift;
mod fixtures;
mod negative_tests;
mod scanner;

use scanner::{scan_database_in_memory, ProbeMode};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn real_cashier_vault_db_passes_schema_ratchet_and_zero_hpp_dump_probe() -> TestResult {
    let tmp = fixtures::build_cashier_vault_db("real_cashier_probe")?;
    let conn = fixtures::open_sqlcipher_conn(&tmp.path, &fixtures::DEK_MAIN)?;
    let report = scan_database_in_memory(
        &conn,
        support::COST_SENTINEL_MINOR,
        support::LEGACY_OWNER_TABLES_MAX,
        ProbeMode::NonLegacyOnly,
    )?;
    assert!(
        report.findings.is_empty(),
        "unexpected HPP/R2 findings in cashier vault.db: {:?}",
        report.findings
    );
    assert_eq!(
        report.legacy_owner_tables.len(),
        support::LEGACY_OWNER_TABLES_MAX,
        "legacy owner table count must equal ratchet 0"
    );
    Ok(())
}

#[test]
fn positive_control_owner_snapshot_detects_cost_sentinel_via_rkyv_le() -> TestResult {
    let tmp = fixtures::build_owner_encrypted_db("positive_control_owner")?;
    let conn = fixtures::open_sqlcipher_conn(&tmp.path, &fixtures::DEK_OWNER)?;
    let report = scan_database_in_memory(
        &conn,
        support::COST_SENTINEL_MINOR,
        support::LEGACY_OWNER_TABLES_MAX,
        ProbeMode::IncludeOwnerSnapshotControl,
    )?;
    let detected_le = report
        .findings
        .iter()
        .any(|f| f.contains("sentinel:i64_le"));
    assert!(
        detected_le,
        "positive control failed to detect cost sentinel in decompressed rkyv LE bytes: {:?}",
        report.findings
    );
    Ok(())
}

#[test]
fn wrong_key_control_rejects_cashier_dek_on_owner_encrypted_db() -> TestResult {
    let tmp = fixtures::build_owner_encrypted_db("wrong_key_control")?;
    let conn = fixtures::open_sqlcipher_conn(&tmp.path, &fixtures::DEK_MAIN)?;
    let read_res = conn.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
        row.get::<_, i64>(0)
    });
    assert!(
        read_res.is_err(),
        "DEK_main must fail to read a SQLCipher database encrypted with DEK_owner"
    );
    Ok(())
}

#[test]
fn r2_tokens_match_core_alpha_beta_and_h3_guards_without_drift() -> TestResult {
    drift::verify_r2_tokens_against_core_guards(
        &support::ALPHA_R2_TOKENS,
        &support::BETA_R2_TOKENS,
        &support::H3_OWNER_VAULT_R2_TOKENS,
    )?;
    assert_eq!(support::ALPHA_R2_TOKENS.len(), 7);
    assert_eq!(support::BETA_R2_TOKENS.len(), 23);
    assert_eq!(support::H3_OWNER_VAULT_R2_TOKENS.len(), 8);
    Ok(())
}
