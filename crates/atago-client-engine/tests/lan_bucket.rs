//! LAN bucket hash contract tests (`ATAGO_LAN_BUCKET_V1`, ADR-0142 decision 6).

use atago_client_engine::lan_bucket::{
    bucket_hash, bucket_id_for, event_sig_digest, BucketEntry, LanBucketError, LAN_BUCKET_PREFIX,
    LAN_BUCKET_SPAN_MICROS,
};
use atago_core::constants::{ED25519_SIG_LEN, MLDSA65_SIG_LEN};
use atago_core::ids::EventId;

fn entry(event: u8, digest: u8) -> BucketEntry {
    BucketEntry {
        event_id: EventId::from_bytes([event; 16]),
        sig_digest: [digest; 32],
    }
}

fn expected_hash(bucket_id: i64, sorted_pairs: &[(u8, u8)]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ATAGO_LAN_BUCKET_V1:");
    hasher.update(&bucket_id.to_be_bytes());
    for (event, digest) in sorted_pairs {
        hasher.update(&[*event; 16]);
        hasher.update(&[*digest; 32]);
    }
    *hasher.finalize().as_bytes()
}

#[test]
fn prefix_and_span_are_frozen() {
    assert_eq!(LAN_BUCKET_PREFIX, b"ATAGO_LAN_BUCKET_V1:");
    assert_eq!(LAN_BUCKET_SPAN_MICROS, 3_600_000_000);
}

#[test]
fn bucket_id_follows_hour_boundaries() {
    assert_eq!(bucket_id_for(0), Ok(0));
    assert_eq!(bucket_id_for(3_599_999_999), Ok(0));
    assert_eq!(bucket_id_for(3_600_000_000), Ok(1));
    assert_eq!(bucket_id_for(1_800_000_000_000_000), Ok(500_000));
}

#[test]
fn bucket_id_rejects_negative_time() {
    assert_eq!(bucket_id_for(-1), Err(LanBucketError::InvalidTimestamp));
}

#[test]
fn sig_digest_is_blake3_of_the_three_signatures_in_order() {
    let ed = [0x01u8; ED25519_SIG_LEN];
    let ml = [0x02u8; MLDSA65_SIG_LEN];
    let actor = [0x03u8; ED25519_SIG_LEN];
    let mut hasher = blake3::Hasher::new();
    hasher.update(&ed);
    hasher.update(&ml);
    hasher.update(&actor);
    assert_eq!(
        event_sig_digest(&ed, &ml, &actor),
        *hasher.finalize().as_bytes()
    );
}

#[test]
fn sig_digest_changes_when_any_signature_changes() {
    let ed = [0x01u8; ED25519_SIG_LEN];
    let ml = [0x02u8; MLDSA65_SIG_LEN];
    let actor = [0x03u8; ED25519_SIG_LEN];
    let base = event_sig_digest(&ed, &ml, &actor);
    let other_ed = [0x09u8; ED25519_SIG_LEN];
    let other_ml = [0x09u8; MLDSA65_SIG_LEN];
    assert_ne!(base, event_sig_digest(&other_ed, &ml, &actor));
    assert_ne!(base, event_sig_digest(&ed, &other_ml, &actor));
    assert_ne!(base, event_sig_digest(&ed, &ml, &other_ed));
}

#[test]
fn bucket_hash_matches_manual_layout_and_sorts_by_event_id() {
    let unsorted = [entry(0x02, 0xb2), entry(0x01, 0xb1)];
    let got = bucket_hash(7, &unsorted);
    assert_eq!(got, Ok(expected_hash(7, &[(0x01, 0xb1), (0x02, 0xb2)])));
}

#[test]
fn bucket_hash_ignores_input_order() {
    let a = [entry(0x01, 0xb1), entry(0x02, 0xb2), entry(0x03, 0xb3)];
    let b = [entry(0x03, 0xb3), entry(0x01, 0xb1), entry(0x02, 0xb2)];
    assert_eq!(bucket_hash(7, &a), bucket_hash(7, &b));
}

#[test]
fn bucket_hash_changes_with_bucket_id_or_digest_or_membership() {
    let base = bucket_hash(7, &[entry(0x01, 0xb1)]);
    assert_ne!(base, bucket_hash(8, &[entry(0x01, 0xb1)]));
    assert_ne!(base, bucket_hash(7, &[entry(0x01, 0xb2)]));
    assert_ne!(
        base,
        bucket_hash(7, &[entry(0x01, 0xb1), entry(0x02, 0xb1)])
    );
}

#[test]
fn bucket_hash_rejects_empty_bucket() {
    assert_eq!(bucket_hash(7, &[]), Err(LanBucketError::EmptyBucket));
}

#[test]
fn bucket_hash_rejects_duplicate_event_id() {
    let dup = [entry(0x01, 0xb1), entry(0x01, 0xb2)];
    assert_eq!(bucket_hash(7, &dup), Err(LanBucketError::DuplicateEventId));
}

#[test]
fn bucket_hash_rejects_negative_bucket_id() {
    assert_eq!(
        bucket_hash(-1, &[entry(0x01, 0xb1)]),
        Err(LanBucketError::InvalidTimestamp)
    );
}
