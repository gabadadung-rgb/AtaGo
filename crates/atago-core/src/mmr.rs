//! Pure Merkle Mountain Range (MMR) accumulator over tenant `event_hash` sequences
//! (Checkpoint Epoch V6 + MMR Peaks, ADR-0168 D4/D5).
//!
//! Peaks are ordered from highest mountain (leftmost) to lowest mountain (rightmost).
//! The exact number of peaks for `leaf_count` is `leaf_count.count_ones() as usize`.

use crate::constants::{
    HASH_LEN, MAX_MMR_PEAKS, MMR_LEAF_HASH_PREFIX, MMR_NODE_HASH_PREFIX, MMR_ROOT_HASH_PREFIX,
};
use crate::error::DomainError;
use crate::ids::Hash32;

/// Expected number of MMR peaks for a given `leaf_count`.
pub const fn expected_peak_count(leaf_count: u64) -> usize {
    leaf_count.count_ones() as usize
}

/// Computes the domain-separated MMR leaf hash: `BLAKE3("ATAGO_MMR_LEAF_V1:" || event_hash)`.
pub fn hash_mmr_leaf(event_hash: &Hash32) -> Hash32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MMR_LEAF_HASH_PREFIX);
    hasher.update(event_hash.as_bytes());
    Hash32::from_bytes(*hasher.finalize().as_bytes())
}

/// Computes the domain-separated MMR internal node hash:
/// `BLAKE3("ATAGO_MMR_NODE_V1:" || left || right)`.
pub fn hash_mmr_node(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MMR_NODE_HASH_PREFIX);
    hasher.update(left.as_bytes());
    hasher.update(right.as_bytes());
    Hash32::from_bytes(*hasher.finalize().as_bytes())
}

/// Validates that `peaks` has the exact cardinality required by `leaf_count`.
pub fn validate_mmr_peaks(leaf_count: u64, peaks: &[Hash32]) -> Result<(), DomainError> {
    let expected = expected_peak_count(leaf_count);
    if expected > MAX_MMR_PEAKS || peaks.len() != expected {
        return Err(DomainError::MalformedCbor);
    }
    Ok(())
}

/// Computes the domain-separated MMR root over `(leaf_count, peaks)`:
/// `BLAKE3("ATAGO_MMR_ROOT_V1:" || leaf_count u64 BE || peaks[0] || ... || peaks[k-1])`.
///
/// For `leaf_count == 0`, `peaks` must be empty and the root is
/// `BLAKE3("ATAGO_MMR_ROOT_V1:" || 0u64 BE)`.
pub fn compute_mmr_root(leaf_count: u64, peaks: &[Hash32]) -> Result<Hash32, DomainError> {
    validate_mmr_peaks(leaf_count, peaks)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(MMR_ROOT_HASH_PREFIX);
    hasher.update(&leaf_count.to_be_bytes());
    for peak in peaks {
        hasher.update(peak.as_bytes());
    }
    Ok(Hash32::from_bytes(*hasher.finalize().as_bytes()))
}

/// Encodes validated MMR peaks into raw concatenated 32-byte blocks (`0..=2048` bytes).
pub fn encode_mmr_peaks(leaf_count: u64, peaks: &[Hash32]) -> Result<Vec<u8>, DomainError> {
    validate_mmr_peaks(leaf_count, peaks)?;
    let mut out = Vec::with_capacity(peaks.len().saturating_mul(HASH_LEN));
    for peak in peaks {
        out.extend_from_slice(peak.as_bytes());
    }
    Ok(out)
}

/// Decodes raw concatenated 32-byte MMR peak blocks and validates cardinality against `leaf_count`.
pub fn decode_mmr_peaks(leaf_count: u64, raw: &[u8]) -> Result<Vec<Hash32>, DomainError> {
    let expected = expected_peak_count(leaf_count);
    let expected_bytes = expected
        .checked_mul(HASH_LEN)
        .ok_or(DomainError::CborLengthOverflow)?;
    if expected > MAX_MMR_PEAKS || raw.len() != expected_bytes {
        return Err(DomainError::InvalidLength {
            field: "mmr_peaks",
            expected: expected_bytes,
            actual: raw.len(),
        });
    }
    let mut peaks = Vec::with_capacity(expected);
    for chunk in raw.chunks_exact(HASH_LEN) {
        let bytes = <[u8; HASH_LEN]>::try_from(chunk).map_err(|_| DomainError::MalformedCbor)?;
        peaks.push(Hash32::from_bytes(bytes));
    }
    Ok(peaks)
}

/// Incremental, `O(log N)`-memory Merkle Mountain Range accumulator.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MmrAccumulator {
    leaf_count: u64,
    peaks: Vec<Hash32>,
}

impl MmrAccumulator {
    /// Creates an empty MMR accumulator (`leaf_count == 0`, no peaks).
    pub fn new() -> Self {
        Self::default()
    }

    /// Resumes an MMR accumulator from a previously persisted `(leaf_count, peaks)` checkpoint.
    pub fn from_peaks(leaf_count: u64, peaks: Vec<Hash32>) -> Result<Self, DomainError> {
        validate_mmr_peaks(leaf_count, &peaks)?;
        Ok(Self { leaf_count, peaks })
    }

    /// Number of tenant events absorbed so far.
    pub fn leaf_count(&self) -> u64 {
        self.leaf_count
    }

    /// Current peaks ordered from highest mountain to lowest mountain.
    pub fn peaks(&self) -> &[Hash32] {
        &self.peaks
    }

    /// Appends one tenant `event_hash` in strict `seq` order and merges completed mountains.
    pub fn push_leaf(&mut self, event_hash: &Hash32) -> Result<(), DomainError> {
        let next_count = self
            .leaf_count
            .checked_add(1)
            .ok_or(DomainError::CborLengthOverflow)?;
        let merges = self.leaf_count.trailing_ones();
        let mut carry = hash_mmr_leaf(event_hash);
        for _ in 0..merges {
            let left = self.peaks.pop().ok_or(DomainError::MalformedCbor)?;
            carry = hash_mmr_node(&left, &carry);
        }
        self.peaks.push(carry);
        self.leaf_count = next_count;
        Ok(())
    }

    /// Computes the current domain-separated MMR root.
    pub fn root(&self) -> Result<Hash32, DomainError> {
        compute_mmr_root(self.leaf_count, &self.peaks)
    }
}
