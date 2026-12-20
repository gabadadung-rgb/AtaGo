//! In-memory SQLCipher R2 Zero-HPP scanner (`H3-gamma`).
//!
//! Scans `sqlite_master`, column definitions, and every row/column value purely in memory
//! without ever writing plaintext dumps to disk.

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_vault_sql::snapshot::MAX_SNAPSHOT_BLOB_BYTES;
use rusqlite::types::ValueRef;
use rusqlite::Connection;

use crate::support::{
    ABSOLUTE_FORBIDDEN_CBOR_HPP_KEYS, ALPHA_R2_TOKENS, BETA_R2_TOKENS, FORBIDDEN_HPP_COLUMNS,
    H3_OWNER_VAULT_R2_TOKENS, LEGACY_OWNER_TABLES,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeMode {
    NonLegacyOnly,
    IncludeOwnerSnapshotControl,
}

#[derive(Debug, Clone, Default)]
pub struct ProbeReport {
    pub legacy_owner_tables: Vec<String>,
    pub findings: Vec<String>,
}

struct SentinelPatterns {
    value: i64,
    ascii: String,
    be: [u8; 8],
    le: [u8; 8],
    cbor_uint: Option<Vec<u8>>,
}

impl SentinelPatterns {
    fn new(value: i64) -> Self {
        let cbor_uint = u64::try_from(value)
            .ok()
            .and_then(|u| encode(&CborValue::Uint(u)).ok());
        Self {
            value,
            ascii: value.to_string(),
            be: value.to_be_bytes(),
            le: value.to_le_bytes(),
            cbor_uint,
        }
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn escape_ident(ident: &str) -> String {
    ident.replace('"', "\"\"")
}

fn is_legacy_owner_table(name: &str) -> bool {
    LEGACY_OWNER_TABLES.contains(&name)
}

fn matching_forbidden_token(name: &str) -> Option<&'static str> {
    FORBIDDEN_HPP_COLUMNS
        .iter()
        .chain(ALPHA_R2_TOKENS.iter())
        .chain(BETA_R2_TOKENS.iter())
        .chain(H3_OWNER_VAULT_R2_TOKENS.iter())
        .copied()
        .find(|token| name.contains(token))
}

fn is_owner_table_candidate(name: &str) -> bool {
    name.starts_with("owner_") || matching_forbidden_token(name).is_some()
}

fn list_user_tables(conn: &Connection) -> Result<Vec<String>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master \
             WHERE type = 'table' AND name NOT LIKE 'sqlite_%' \
             ORDER BY name",
        )
        .map_err(|e| format!("sqlite_master query failed: {e}"))?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|e| format!("sqlite_master map failed: {e}"))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| format!("sqlite_master row failed: {e}"))?);
    }
    Ok(out)
}

fn list_table_columns(conn: &Connection, table: &str) -> Result<Vec<String>, String> {
    let sql = format!("PRAGMA table_info(\"{}\")", escape_ident(table));
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("pragma_table_info failed for {table}: {e}"))?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|e| format!("pragma_table_info map failed for {table}: {e}"))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| format!("pragma_table_info row failed for {table}: {e}"))?);
    }
    Ok(out)
}

fn check_table_schema(
    conn: &Connection,
    table: &str,
    report: &mut ProbeReport,
) -> Result<(), String> {
    if is_legacy_owner_table(table) {
        report.legacy_owner_tables.push(table.to_owned());
        return Ok(());
    }
    if is_owner_table_candidate(table) {
        report
            .findings
            .push(format!("owner_table:unlisted:{table}"));
    }
    for col in list_table_columns(conn, table)? {
        if let Some(token) = matching_forbidden_token(&col) {
            report
                .findings
                .push(format!("schema_col:{table}.{col}:{token}"));
        }
    }
    Ok(())
}

pub fn scan_schema_ratchet_in_memory(
    conn: &Connection,
    max_legacy_tables: usize,
) -> Result<ProbeReport, String> {
    let mut report = ProbeReport::default();
    for table in list_user_tables(conn)? {
        check_table_schema(conn, &table, &mut report)?;
    }
    if report.legacy_owner_tables.len() > max_legacy_tables {
        report.findings.push(format!(
            "legacy_owner_ratchet_exceeded:{} > {max_legacy_tables}",
            report.legacy_owner_tables.len()
        ));
    }
    Ok(report)
}

fn scan_bytes_for_sentinels(
    ctx: &str,
    bytes: &[u8],
    patterns: &SentinelPatterns,
    findings: &mut Vec<String>,
) {
    if contains_subslice(bytes, patterns.ascii.as_bytes()) {
        findings.push(format!("{ctx}:sentinel:ascii"));
    }
    if contains_subslice(bytes, &patterns.be) {
        findings.push(format!("{ctx}:sentinel:i64_be"));
    }
    if contains_subslice(bytes, &patterns.le) {
        findings.push(format!("{ctx}:sentinel:i64_le"));
    }
    if let Some(cbor_pat) = &patterns.cbor_uint {
        if contains_subslice(bytes, cbor_pat) {
            findings.push(format!("{ctx}:sentinel:cbor_uint"));
        }
    }
}

fn scan_cbor_map_entries(
    ctx: &str,
    entries: &[(&str, CborValue<'_>)],
    patterns: &SentinelPatterns,
    findings: &mut Vec<String>,
) {
    for (k, v) in entries {
        if ABSOLUTE_FORBIDDEN_CBOR_HPP_KEYS.contains(k) {
            findings.push(format!("{ctx}:cbor_key:{k}"));
        }
        scan_cbor_value(ctx, v, patterns, findings);
    }
}

fn scan_cbor_value(
    ctx: &str,
    val: &CborValue<'_>,
    patterns: &SentinelPatterns,
    findings: &mut Vec<String>,
) {
    match val {
        CborValue::Uint(u) => {
            if i64::try_from(*u).ok() == Some(patterns.value) {
                findings.push(format!("{ctx}:sentinel:cbor_uint"));
            }
        }
        CborValue::Text(s) => {
            if s.contains(&patterns.ascii) {
                findings.push(format!("{ctx}:sentinel:cbor_text"));
            }
        }
        CborValue::Bytes(b) => scan_bytes_for_sentinels(ctx, b, patterns, findings),
        CborValue::TextList(items) => {
            for s in items {
                if s.contains(&patterns.ascii) {
                    findings.push(format!("{ctx}:sentinel:cbor_text_list"));
                }
            }
        }
        CborValue::MapList(maps) => {
            for entries in maps {
                scan_cbor_map_entries(ctx, entries, patterns, findings);
            }
        }
        CborValue::Map(entries) => scan_cbor_map_entries(ctx, entries, patterns, findings),
    }
}

fn scan_blob_cell(
    ctx: &str,
    bytes: &[u8],
    patterns: &SentinelPatterns,
    findings: &mut Vec<String>,
) {
    scan_bytes_for_sentinels(ctx, bytes, patterns, findings);
    if let Ok(decompressed) =
        atago_zstd_frame::decompress_zstd_dict_or_plain_bounded(bytes, MAX_SNAPSHOT_BLOB_BYTES)
    {
        let zctx = format!("{ctx}:zstd");
        scan_bytes_for_sentinels(&zctx, &decompressed, patterns, findings);
    }
    if let Ok(cbor) = decode_deterministic(bytes) {
        let cctx = format!("{ctx}:cbor");
        scan_cbor_value(&cctx, &cbor, patterns, findings);
    }
}

fn scan_value_ref(
    ctx: &str,
    value: ValueRef<'_>,
    patterns: &SentinelPatterns,
    findings: &mut Vec<String>,
) {
    match value {
        ValueRef::Null | ValueRef::Real(_) => {}
        ValueRef::Integer(v) => {
            if v == patterns.value {
                findings.push(format!("{ctx}:sentinel:integer"));
            }
        }
        ValueRef::Text(bytes) => {
            if contains_subslice(bytes, patterns.ascii.as_bytes()) {
                findings.push(format!("{ctx}:sentinel:ascii"));
            }
        }
        ValueRef::Blob(bytes) => scan_blob_cell(ctx, bytes, patterns, findings),
    }
}

fn scan_table_rows(
    conn: &Connection,
    table: &str,
    patterns: &SentinelPatterns,
    findings: &mut Vec<String>,
) -> Result<(), String> {
    let cols = list_table_columns(conn, table)?;
    let sql = format!("SELECT * FROM \"{}\"", escape_ident(table));
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("select failed for {table}: {e}"))?;
    let mut rows = stmt
        .query([])
        .map_err(|e| format!("query failed for {table}: {e}"))?;
    let mut row_idx = 0usize;
    while let Some(row) = rows
        .next()
        .map_err(|e| format!("row step failed for {table}: {e}"))?
    {
        for (col_idx, col_name) in cols.iter().enumerate() {
            let value = row
                .get_ref(col_idx)
                .map_err(|e| format!("get_ref failed for {table}.{col_name}: {e}"))?;
            let ctx = format!("{table}[{row_idx}].{col_name}");
            scan_value_ref(&ctx, value, patterns, findings);
        }
        row_idx = row_idx.saturating_add(1);
    }
    Ok(())
}

pub fn scan_database_in_memory(
    conn: &Connection,
    sentinel: i64,
    max_legacy_tables: usize,
    mode: ProbeMode,
) -> Result<ProbeReport, String> {
    let mut report = scan_schema_ratchet_in_memory(conn, max_legacy_tables)?;
    let patterns = SentinelPatterns::new(sentinel);
    for table in list_user_tables(conn)? {
        let should_scan = match mode {
            ProbeMode::NonLegacyOnly => !is_legacy_owner_table(&table),
            ProbeMode::IncludeOwnerSnapshotControl => table == "owner_snapshot_blob",
        };
        if should_scan {
            scan_table_rows(conn, &table, &patterns, &mut report.findings)?;
        }
    }
    Ok(report)
}
