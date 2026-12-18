//! Shared decoding helpers for fixed-length BLOB identifiers stored in local tables.

use atago_core::constants::UUID_LEN;
use atago_core::error::DomainError;

/// Converts a stored BLOB into a 16-byte identifier, failing closed on a corrupt length.
pub(crate) fn blob_to_id(bytes: Vec<u8>) -> Result<[u8; UUID_LEN], DomainError> {
    <[u8; UUID_LEN]>::try_from(bytes).map_err(|_| DomainError::DatabaseCorrupt)
}

/// Optional variant of [`blob_to_id`] for nullable BLOB columns.
pub(crate) fn opt_blob_to_id(
    bytes: Option<Vec<u8>>,
) -> Result<Option<[u8; UUID_LEN]>, DomainError> {
    bytes.map(blob_to_id).transpose()
}
