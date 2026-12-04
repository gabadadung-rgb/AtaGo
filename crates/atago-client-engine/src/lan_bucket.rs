//! LAN bucket hashes used only to find which hours differ between peers (ADR-0142 decision 6).
//!
//! These hashes are NOT a second event preimage: event validity always comes from full
//! signature verification. Pure functions only: no I/O and no change to `atago_core::admit()`.

use atago_core::constants::{ED25519_SIG_LEN, HASH_LEN, MLDSA65_SIG_LEN};
use atago_core::ids::EventId;
use std::fmt;

/// Domain-separation prefix for LAN bucket hashes.
pub const LAN_BUCKET_PREFIX: &[u8] = b"ATAGO_LAN_BUCKET_V1:";

/// Bucket width: one hour in microseconds.
pub const LAN_BUCKET_SPAN_MICROS: i64 = 3_600_000_000;

/// One event inside a bucket: its id and the digest of its three signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BucketEntry {
    pub event_id: EventId,
    pub sig_digest: [u8; HASH_LEN],
}

/// Structured failures for invalid inputs (fail-closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanBucketError {
    InvalidTimestamp,
    EmptyBucket,
    DuplicateEventId,
}

impl fmt::Display for LanBucketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::InvalidTimestamp => "Waktu yang diterima tidak valid dan tidak dapat diproses.",
            Self::EmptyBucket => {
                "Kelompok data per jam masih kosong, jadi belum ada yang dihitung."
            }
            Self::DuplicateEventId => "Ada event yang sama tercatat dua kali dalam satu kelompok.",
        };
        f.write_str(text)
    }
}

impl std::error::Error for LanBucketError {}

/// Hour bucket of an event time (`occurred_at / 3_600_000_000`, integer division).
pub fn bucket_id_for(occurred_at_us: i64) -> Result<i64, LanBucketError> {
    if occurred_at_us < 0 {
        return Err(LanBucketError::InvalidTimestamp);
    }
    Ok(occurred_at_us / LAN_BUCKET_SPAN_MICROS)
}

/// `BLAKE3-256(sig_ed25519 || sig_mldsa65 || sig_actor_ed25519)`.
pub fn event_sig_digest(
    sig_ed25519: &[u8; ED25519_SIG_LEN],
    sig_mldsa65: &[u8; MLDSA65_SIG_LEN],
    sig_actor_ed25519: &[u8; ED25519_SIG_LEN],
) -> [u8; HASH_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(sig_ed25519);
    hasher.update(sig_mldsa65);
    hasher.update(sig_actor_ed25519);
    *hasher.finalize().as_bytes()
}

/// `BLAKE3("ATAGO_LAN_BUCKET_V1:" || bucket_id (i64 BE) || (event_id || sig_digest)...)`,
/// with entries sorted by `event_id`. Input order does not matter.
pub fn bucket_hash(
    bucket_id: i64,
    entries: &[BucketEntry],
) -> Result<[u8; HASH_LEN], LanBucketError> {
    if bucket_id < 0 {
        return Err(LanBucketError::InvalidTimestamp);
    }
    if entries.is_empty() {
        return Err(LanBucketError::EmptyBucket);
    }
    let mut sorted = entries.to_vec();
    sorted.sort_by_key(|entry| entry.event_id);
    if sorted
        .windows(2)
        .any(|pair| matches!(pair, [a, b] if a.event_id == b.event_id))
    {
        return Err(LanBucketError::DuplicateEventId);
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(LAN_BUCKET_PREFIX);
    hasher.update(&bucket_id.to_be_bytes());
    for entry in &sorted {
        hasher.update(entry.event_id.as_bytes().as_slice());
        hasher.update(&entry.sig_digest);
    }
    Ok(*hasher.finalize().as_bytes())
}
