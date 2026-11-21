//! AtaGO local SQLCipher database (SAD section 6, ADR-0070).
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

pub mod guarded;
pub mod record;
pub mod schema;

use atago_core::error::DomainError;
use rusqlite::{Connection, OptionalExtension};
use std::path::Path;
use zeroize::Zeroizing;

const DEK_HEX_CHARS: usize = 64;
const SQLITE_PRIMARY_CODE_MASK: i32 = 0xff;
const SQLITE_CORRUPT: i32 = 11;
const SQLITE_NOTADB: i32 = 26;

pub struct LocalDb {
    conn: Connection,
}

impl Drop for LocalDb {
    fn drop(&mut self) {
        // `Connection`'s own Drop closes the handle after this body.
    }
}

impl LocalDb {
    pub fn open(path: &Path, dek: &[u8; 32]) -> Result<Self, DomainError> {
        let conn = Connection::open(path).map_err(map_open_error)?;
        apply_raw_key(&conn, dek)?;
        verify_readable(&conn)?;
        apply_schema(&conn)?;
        Ok(Self { conn })
    }

    pub fn execute(&self, sql: &str) -> Result<(), DomainError> {
        self.conn.execute_batch(sql).map_err(map_statement_error)
    }

    pub fn query_optional_text(&self, sql: &str) -> Result<Option<String>, DomainError> {
        self.conn
            .query_row(sql, [], |row| row.get(0))
            .optional()
            .map_err(map_statement_error)
    }
}

fn apply_raw_key(conn: &Connection, dek: &[u8; 32]) -> Result<(), DomainError> {
    let hex = encode_dek_hex(dek);
    let pragma = Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", hex.as_str()));
    conn.execute_batch(pragma.as_str())
        .map_err(map_open_error)?;
    Ok(())
}

fn verify_readable(conn: &Connection) -> Result<(), DomainError> {
    let count = conn.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
        row.get::<_, i64>(0)
    });
    count.map(|_| ()).map_err(map_open_error)
}

fn apply_schema(conn: &Connection) -> Result<(), DomainError> {
    for statement in [
        schema::CREATE_META,
        schema::CREATE_EVENTS,
        schema::CREATE_OUTBOX,
        schema::CREATE_CACHE,
        schema::TRIGGER_NO_UPDATE,
        schema::TRIGGER_NO_DELETE,
    ] {
        conn.execute_batch(statement).map_err(map_statement_error)?;
    }
    Ok(())
}

fn encode_dek_hex(dek: &[u8; 32]) -> Zeroizing<String> {
    let mut hex = String::with_capacity(DEK_HEX_CHARS);
    for byte in dek {
        push_hex_digit(&mut hex, byte >> 4);
        push_hex_digit(&mut hex, byte & 0x0f);
    }
    Zeroizing::new(hex)
}

fn push_hex_digit(out: &mut String, nibble: u8) {
    const HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";
    let index = usize::from(nibble & 0x0f);
    if let Some(digit) = HEX_DIGITS.get(index) {
        out.push(char::from(*digit));
    }
}

fn primary_sqlite_code(err: &rusqlite::Error) -> Option<i32> {
    match err {
        rusqlite::Error::SqliteFailure(sqlite_err, _) => {
            Some(sqlite_err.extended_code & SQLITE_PRIMARY_CODE_MASK)
        }
        _ => None,
    }
}

fn map_open_error(err: rusqlite::Error) -> DomainError {
    if primary_sqlite_code(&err) == Some(SQLITE_CORRUPT) {
        DomainError::DatabaseCorrupt
    } else {
        DomainError::DatabaseUnavailable
    }
}

fn map_statement_error(err: rusqlite::Error) -> DomainError {
    match primary_sqlite_code(&err) {
        Some(SQLITE_CORRUPT) => DomainError::DatabaseCorrupt,
        Some(SQLITE_NOTADB) => DomainError::DatabaseUnavailable,
        _ => DomainError::DatabaseFailed,
    }
}
