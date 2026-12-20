//! Synthetic negative tests proving the H3-gamma R2 dump probe rejects every leak class.

use atago_core::cbor::{encode, CborValue};

use crate::drift;
use crate::fixtures::open_in_memory_sqlite;
use crate::scanner::{scan_database_in_memory, scan_schema_ratchet_in_memory, ProbeMode};
use crate::support::{
    ALPHA_R2_TOKENS, BETA_R2_TOKENS, COST_SENTINEL_MINOR, H3_OWNER_VAULT_R2_TOKENS,
    LEGACY_OWNER_TABLES_MAX,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn neg_01_owner_table_count_exceeds_ratchet() -> TestResult {
    let conn = open_in_memory_sqlite()?;
    conn.execute_batch(
        "CREATE TABLE owner_audit_queue (id INTEGER PRIMARY KEY);
         CREATE TABLE owner_margin_policies (id INTEGER PRIMARY KEY);
         CREATE TABLE owner_review_resolutions (id INTEGER PRIMARY KEY);
         CREATE TABLE owner_snapshot_blob (id INTEGER PRIMARY KEY);
         CREATE TABLE owner_secret_costs (id INTEGER PRIMARY KEY);",
    )?;
    let report = scan_schema_ratchet_in_memory(&conn, LEGACY_OWNER_TABLES_MAX)?;
    assert!(
        !report.findings.is_empty(),
        "any Owner table must fail LEGACY_OWNER_TABLES_MAX = 0 ratchet"
    );
    Ok(())
}

#[test]
fn neg_02_unknown_owner_table_name_within_ratchet() -> TestResult {
    let conn = open_in_memory_sqlite()?;
    conn.execute_batch("CREATE TABLE owner_unlisted_costs (id INTEGER PRIMARY KEY);")?;
    let report = scan_schema_ratchet_in_memory(&conn, LEGACY_OWNER_TABLES_MAX)?;
    assert!(
        !report.findings.is_empty(),
        "unlisted Owner table name must fail exact legacy allowlist check"
    );
    Ok(())
}

#[test]
fn neg_03_non_legacy_table_with_forbidden_hpp_column() -> TestResult {
    let conn = open_in_memory_sqlite()?;
    conn.execute_batch(
        "CREATE TABLE cashier_items (id INTEGER PRIMARY KEY, cost_price_minor INTEGER);",
    )?;
    let report = scan_schema_ratchet_in_memory(&conn, LEGACY_OWNER_TABLES_MAX)?;
    assert!(
        !report.findings.is_empty(),
        "forbidden HPP column in non-legacy table must fail schema scan"
    );
    Ok(())
}

#[test]
fn neg_04_ascii_cost_sentinel_in_non_legacy_text_column() -> TestResult {
    let conn = open_in_memory_sqlite()?;
    conn.execute_batch("CREATE TABLE cashier_notes (id INTEGER PRIMARY KEY, note TEXT);")?;
    conn.execute(
        "INSERT INTO cashier_notes (id, note) VALUES (1, ?1)",
        [format!("modal={COST_SENTINEL_MINOR}")],
    )?;
    let report = scan_database_in_memory(
        &conn,
        COST_SENTINEL_MINOR,
        LEGACY_OWNER_TABLES_MAX,
        ProbeMode::NonLegacyOnly,
    )?;
    assert!(
        report.findings.iter().any(|f| f.contains("sentinel:ascii")),
        "ASCII decimal sentinel in TEXT column must be detected: {:?}",
        report.findings
    );
    Ok(())
}

#[test]
fn neg_05_be_and_le_cost_sentinel_in_non_legacy_blob_column() -> TestResult {
    let conn = open_in_memory_sqlite()?;
    conn.execute_batch("CREATE TABLE cashier_blobs (id INTEGER PRIMARY KEY, payload BLOB);")?;
    let be = COST_SENTINEL_MINOR.to_be_bytes();
    let le = COST_SENTINEL_MINOR.to_le_bytes();
    conn.execute(
        "INSERT INTO cashier_blobs (id, payload) VALUES (1, ?1)",
        [&be[..]],
    )?;
    conn.execute(
        "INSERT INTO cashier_blobs (id, payload) VALUES (2, ?1)",
        [&le[..]],
    )?;
    let report = scan_database_in_memory(
        &conn,
        COST_SENTINEL_MINOR,
        LEGACY_OWNER_TABLES_MAX,
        ProbeMode::NonLegacyOnly,
    )?;
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.contains("sentinel:i64_be")),
        "BE sentinel must be detected: {:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.contains("sentinel:i64_le")),
        "LE sentinel must be detected: {:?}",
        report.findings
    );
    Ok(())
}

#[test]
fn neg_06_nested_cbor_cost_sentinel_and_forbidden_key_in_blob() -> TestResult {
    let conn = open_in_memory_sqlite()?;
    conn.execute_batch("CREATE TABLE cashier_cbor (id INTEGER PRIMARY KEY, cbor BLOB);")?;
    let sentinel_u64 = u64::try_from(COST_SENTINEL_MINOR)?;
    let nested = CborValue::Map(vec![(
        "body",
        CborValue::Map(vec![("cost_price_minor", CborValue::Uint(sentinel_u64))]),
    )]);
    let encoded = encode(&nested).map_err(|e| format!("{e:?}"))?;
    conn.execute(
        "INSERT INTO cashier_cbor (id, cbor) VALUES (1, ?1)",
        [&encoded],
    )?;
    let report = scan_database_in_memory(
        &conn,
        COST_SENTINEL_MINOR,
        LEGACY_OWNER_TABLES_MAX,
        ProbeMode::NonLegacyOnly,
    )?;
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.contains("cbor_key:cost_price_minor")),
        "forbidden nested CBOR key must be detected: {:?}",
        report.findings
    );
    assert!(
        report.findings.iter().any(|f| f.contains("sentinel:cbor")),
        "nested CBOR sentinel value must be detected: {:?}",
        report.findings
    );
    Ok(())
}

#[test]
fn neg_07_r2_token_drift_missing_or_extra_detected() -> TestResult {
    let mut missing_alpha: Vec<&str> = ALPHA_R2_TOKENS.to_vec();
    missing_alpha.pop();
    assert!(drift::verify_r2_tokens_against_core_guards(
        &missing_alpha,
        &BETA_R2_TOKENS,
        &H3_OWNER_VAULT_R2_TOKENS,
    )
    .is_err());
    let mut extra_beta: Vec<&str> = BETA_R2_TOKENS.to_vec();
    extra_beta.push("unexpected_drift_token");
    assert!(drift::verify_r2_tokens_against_core_guards(
        &ALPHA_R2_TOKENS,
        &extra_beta,
        &H3_OWNER_VAULT_R2_TOKENS,
    )
    .is_err());
    let mut missing_h3: Vec<&str> = H3_OWNER_VAULT_R2_TOKENS.to_vec();
    missing_h3.pop();
    assert!(drift::verify_r2_tokens_against_core_guards(
        &ALPHA_R2_TOKENS,
        &BETA_R2_TOKENS,
        &missing_h3,
    )
    .is_err());
    let mut extra_h3: Vec<&str> = H3_OWNER_VAULT_R2_TOKENS.to_vec();
    extra_h3.push("unexpected_h3_token");
    assert!(drift::verify_r2_tokens_against_core_guards(
        &ALPHA_R2_TOKENS,
        &BETA_R2_TOKENS,
        &extra_h3,
    )
    .is_err());
    Ok(())
}
