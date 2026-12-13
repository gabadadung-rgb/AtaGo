//! Streaming `O(1)`-memory digest builder for immutable append-only Fase 12B-3 tables
//! (Checkpoint Epoch V6, ADR-0168 D2 & SPEC-12B3-036).
//!
//! Each table digest is domain-separated by `table_name`, enforces strictly ascending raw row
//! keys (rejecting out-of-order or duplicate keys), and binds the final `row_count`.

use std::cmp::Ordering;

use crate::checkpoint_12b1a::{encode_master_row, ordered_unique, EpochCheckpointMasterRow};
use crate::checkpoint_12b3::CHECKPOINT_V6_APPEND_TABLES;
use crate::constants::EPOCH_CHECKPOINT_V6_APPEND_DIGEST_PREFIX;
use crate::error::DomainError;
use crate::ids::Hash32;

/// Sealed digest and row count of one immutable append-only table up to `epoch.last_server_seq`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppendOnlyTableDigest {
    pub row_count: u64,
    pub digest: Hash32,
}

/// Streaming BLAKE3 digest builder requiring rows in strict ascending byte-key order.
pub struct AppendOnlyTableHasher {
    table_name: &'static str,
    hasher: blake3::Hasher,
    row_count: u64,
    last_key: Option<Vec<u8>>,
}

impl AppendOnlyTableHasher {
    /// Initializes a streaming hasher for one of the 7 allowed V6 append-only tables.
    pub fn new(table_name: &'static str) -> Result<Self, DomainError> {
        if !CHECKPOINT_V6_APPEND_TABLES.contains(&table_name) {
            return Err(DomainError::MalformedCbor);
        }
        let name_len = u32::try_from(table_name.len()).map_err(|_| DomainError::MalformedCbor)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(EPOCH_CHECKPOINT_V6_APPEND_DIGEST_PREFIX);
        hasher.update(&name_len.to_be_bytes());
        hasher.update(table_name.as_bytes());
        Ok(Self {
            table_name,
            hasher,
            row_count: 0,
            last_key: None,
        })
    }

    /// Feeds the next canonical row; rejects wrong table, empty fields, duplicate, or out-of-order keys.
    pub fn push_row(&mut self, row: &EpochCheckpointMasterRow) -> Result<(), DomainError> {
        if row.table_name != self.table_name || row.key.is_empty() || row.canonical_row.is_empty() {
            return Err(DomainError::MalformedCbor);
        }
        if let Some(prev) = &self.last_key {
            match row.key.cmp(prev) {
                Ordering::Greater => {}
                Ordering::Equal => return Err(DomainError::DuplicateMapKey),
                Ordering::Less => return Err(DomainError::MalformedCbor),
            }
        }
        let encoded = encode_master_row(row)?;
        let next_count = self
            .row_count
            .checked_add(1)
            .ok_or(DomainError::CborLengthOverflow)?;
        self.hasher.update(&encoded);
        self.row_count = next_count;
        self.last_key = Some(row.key.clone());
        Ok(())
    }

    /// Finalizes the table digest, binding the trailing `row_count` (`u64` big-endian).
    pub fn finish(mut self) -> AppendOnlyTableDigest {
        self.hasher.update(&self.row_count.to_be_bytes());
        AppendOnlyTableDigest {
            row_count: self.row_count,
            digest: Hash32::from_bytes(*self.hasher.finalize().as_bytes()),
        }
    }
}

/// Order-independent convenience wrapper: sorts and deduplicates `rows` then computes the same
/// digest as [`AppendOnlyTableHasher`].
pub fn compute_append_table_digest(
    table_name: &'static str,
    rows: &[EpochCheckpointMasterRow],
) -> Result<AppendOnlyTableDigest, DomainError> {
    let mut hasher = AppendOnlyTableHasher::new(table_name)?;
    for row in rows {
        if row.table_name != table_name {
            return Err(DomainError::MalformedCbor);
        }
    }
    let sorted = ordered_unique(rows, |r| r.key.as_slice())?;
    for row in sorted.values() {
        hasher.push_row(row)?;
    }
    Ok(hasher.finish())
}
