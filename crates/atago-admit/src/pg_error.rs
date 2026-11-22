//! PostgreSQL error classification for the worker.
//!
//! SQLSTATE classification is pure and deterministic. Unknown states and constraint names
//! fail closed. The adapter only inspects an error; it does not execute SQL or retry operations.

use crate::error::WorkerError;
use crate::unique::{classify_unique_violation, UniqueViolationKind};

/// Classified PostgreSQL error for worker decision-making.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PgErrorClass {
    /// SQLSTATE 23505, classified by the exact constraint name.
    Unique(UniqueViolationKind),
    /// SQLSTATE 42501: insufficient privilege.
    PermissionDenied,
    /// Connection exception (class 08) or server shutdown (57P01).
    Unavailable,
    /// Any other SQLSTATE, including an unknown or malformed value.
    Other(String),
}

fn is_valid_sqlstate(sqlstate: &str) -> bool {
    sqlstate.len() == 5
        && sqlstate
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
}

/// Classify a SQLSTATE and optional constraint name without accessing the database.
///
/// A missing constraint name for 23505 is treated as unknown and fails closed.
pub fn classify_sqlstate(sqlstate: &str, constraint: Option<&str>) -> PgErrorClass {
    if !is_valid_sqlstate(sqlstate) {
        return PgErrorClass::Other(sqlstate.to_owned());
    }

    match sqlstate {
        "23505" => PgErrorClass::Unique(classify_unique_violation(constraint.unwrap_or(""))),
        "42501" => PgErrorClass::PermissionDenied,
        "57P01" => PgErrorClass::Unavailable,
        _ if sqlstate.starts_with("08") => PgErrorClass::Unavailable,
        _ => PgErrorClass::Other(sqlstate.to_owned()),
    }
}

/// Return `Unavailable` only when the underlying PostgreSQL connection is closed.
pub fn classify_closed(is_closed: bool) -> Option<PgErrorClass> {
    if is_closed {
        Some(PgErrorClass::Unavailable)
    } else {
        None
    }
}

/// Adapt a PostgreSQL client error into a worker classification.
///
/// Database errors use their SQLSTATE and, when available, their exact constraint name.
/// Non-database closed connections are classified as unavailable.
pub fn pg_error_class(error: &postgres::Error) -> PgErrorClass {
    if let Some(db_error) = error.as_db_error() {
        return classify_sqlstate(db_error.code().code(), db_error.constraint());
    }

    match classify_closed(error.is_closed()) {
        Some(class) => class,
        None => PgErrorClass::Other(String::new()),
    }
}

/// Convert a PostgreSQL error to the worker's safe, user-facing error type.
///
/// Unique violations retain SQLSTATE 23505 in the generic worker error. Callers that need
/// the unique-violation subtype must use `pg_error_class` before converting the error.
pub fn map_pg_error(error: &postgres::Error) -> WorkerError {
    match pg_error_class(error) {
        PgErrorClass::PermissionDenied => WorkerError::DatabasePermissionDenied,
        PgErrorClass::Unavailable => WorkerError::DatabaseUnavailable,
        PgErrorClass::Unique(_) => WorkerError::DatabaseOther {
            sqlstate: "23505".to_owned(),
        },
        PgErrorClass::Other(sqlstate) => WorkerError::DatabaseOther { sqlstate },
    }
}
