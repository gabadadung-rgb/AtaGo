//! Schema definition for `owner_vault.db` (reuses Owner table DDL from `crate::schema`).

use atago_core::error::DomainError;
use rusqlite::Connection;

use crate::{map_statement_error, schema};

pub(crate) const CREATE_OWNER_META: &str = "
    CREATE TABLE IF NOT EXISTS owner_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
";

const OWNER_SCHEMA_STATEMENTS: &[&str] = &[
    CREATE_OWNER_META,
    schema::CREATE_OWNER_SNAPSHOT_BLOB,
    schema::CREATE_OWNER_REVIEW_RESOLUTIONS,
    schema::TRIGGER_REVIEW_RESOLUTIONS_NO_UPDATE,
    schema::TRIGGER_REVIEW_RESOLUTIONS_NO_DELETE,
    schema::CREATE_OWNER_MARGIN_POLICIES,
    schema::CREATE_OWNER_AUDIT_QUEUE,
];

/// Applies the isolated Owner-only schema to `owner_vault.db`.
pub(crate) fn apply_owner_schema(conn: &Connection) -> Result<(), DomainError> {
    for statement in OWNER_SCHEMA_STATEMENTS {
        conn.execute_batch(statement).map_err(map_statement_error)?;
    }
    Ok(())
}
