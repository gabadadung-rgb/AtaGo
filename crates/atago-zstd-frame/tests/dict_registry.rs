//! Integration tests for dictionary negotiation and registry (ADR-0164 K2-β).

use atago_zstd_frame::{negotiate_dict_id, DICT_ID_RESERVED};

#[test]
fn empty_mine_returns_none() {
    assert_eq!(negotiate_dict_id(&[], &[1, 2]), None);
}

#[test]
fn empty_peer_returns_none() {
    assert_eq!(negotiate_dict_id(&[1, 2], &[]), None);
}

#[test]
fn no_overlap_returns_none() {
    assert_eq!(negotiate_dict_id(&[1, 2], &[3, 4]), None);
}

#[test]
fn picks_highest_shared() {
    assert_eq!(negotiate_dict_id(&[1, 2, 3], &[1, 2]), Some(2));
}

#[test]
fn order_does_not_matter() {
    assert_eq!(negotiate_dict_id(&[3, 1, 2], &[2, 3]), Some(3));
}

#[test]
fn reserved_only_returns_none() {
    let reserved = [DICT_ID_RESERVED];
    assert_eq!(negotiate_dict_id(&reserved, &reserved), None);
}

#[test]
fn reserved_ignored_when_shared() {
    let both = [DICT_ID_RESERVED, 1];
    assert_eq!(negotiate_dict_id(&both, &both), Some(1));
}

#[test]
fn duplicates_tolerated() {
    assert_eq!(negotiate_dict_id(&[2, 2, 1], &[1, 2, 2]), Some(2));
}

#[test]
fn result_is_symmetric() {
    let a = [1, 2, 5];
    let b = [2, 3, 1];
    assert_eq!(negotiate_dict_id(&a, &b), Some(2));
    assert_eq!(negotiate_dict_id(&b, &a), Some(2));
}

// ----- Registry (ADR-0164 K2-β) -----

use atago_zstd_frame::{supported_dict_ids, ZstdDict, DICT_ID_V1, ZSTD_DICTS};

/// BLAKE3 of assets/dict_v1.bin, computed independently from disk (offline blake3 1.8.7 tool).
const DICT_V1_BLAKE3: [u8; 32] = [
    0x69, 0xc7, 0xc8, 0xca, 0x4a, 0x42, 0xbc, 0xa3, 0xc3, 0xa3, 0xb2, 0x78, 0x97, 0xee, 0x11, 0x3a,
    0x8e, 0xee, 0xcd, 0x54, 0xd7, 0x18, 0xa1, 0x82, 0x3c, 0x63, 0xd8, 0x10, 0x76, 0xc6, 0x6b, 0x0c,
];
/// Zstd dictionary magic 0xEC30A437, little-endian.
const ZSTD_DICT_MAGIC_LE: [u8; 4] = [0x37, 0xA4, 0x30, 0xEC];
/// Internal zstd dictionary id 32768 set by scripts/train_zstd_dict_v1.sh.
const DICT_V1_INTERNAL_ID_LE: [u8; 4] = [0x00, 0x80, 0x00, 0x00];

fn v1() -> Option<&'static ZstdDict> {
    ZSTD_DICTS.iter().find(|d| d.id == DICT_ID_V1)
}

#[test]
fn registry_contains_v1() {
    assert!(v1().is_some());
}

#[test]
fn registry_ids_are_unique_and_never_reserved() {
    let mut ids: Vec<u32> = ZSTD_DICTS.iter().map(|d| d.id).collect();
    assert!(!ids.is_empty());
    assert!(!ids.contains(&DICT_ID_RESERVED));
    let before = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), before);
}

#[test]
fn supported_ids_match_registry() {
    let ids: Vec<u32> = ZSTD_DICTS.iter().map(|d| d.id).collect();
    assert!(!ids.is_empty());
    assert_eq!(supported_dict_ids(), ids);
}

#[test]
fn dict_v1_bytes_are_locked_by_blake3() {
    let hash = v1().map(|d| *blake3::hash(d.bytes).as_bytes());
    assert_eq!(hash, Some(DICT_V1_BLAKE3));
}

#[test]
fn dict_v1_is_a_zstd_dictionary_with_private_internal_id() {
    let bytes = v1().map(|d| d.bytes);
    assert_eq!(
        bytes.and_then(|b| b.get(..4)),
        Some(&ZSTD_DICT_MAGIC_LE[..])
    );
    assert_eq!(
        bytes.and_then(|b| b.get(4..8)),
        Some(&DICT_V1_INTERNAL_ID_LE[..])
    );
}
