//! Contract and adversarial tests for the Merkle Mountain Range (MMR) accumulator and proofs
//! (Checkpoint Epoch V6 + MMR Peaks, ADR-0168 D4/D5).

use atago_core::constants::{
    MAX_MMR_PEAKS, MMR_LEAF_HASH_PREFIX, MMR_NODE_HASH_PREFIX, MMR_ROOT_HASH_PREFIX,
};
use atago_core::error::DomainError;
use atago_core::ids::Hash32;
use atago_core::mmr::{
    compute_mmr_root, decode_mmr_peaks, encode_mmr_peaks, hash_mmr_leaf, hash_mmr_node,
    MmrAccumulator,
};
use atago_core::mmr_proof::{build_mmr_inclusion_proof, verify_mmr_inclusion_proof};

fn sample_event_hash(seed: u64) -> Hash32 {
    let mut preimage = b"ATAGO_TEST_MMR_EVENT:".to_vec();
    preimage.extend_from_slice(&seed.to_be_bytes());
    Hash32::from_bytes(*blake3::hash(&preimage).as_bytes())
}

fn sample_leaves(count: u64) -> Vec<Hash32> {
    (0..count).map(sample_event_hash).collect()
}

#[test]
fn empty_mmr_leaf_count_zero_is_explicitly_locked() -> Result<(), DomainError> {
    let acc = MmrAccumulator::new();
    assert_eq!(acc.leaf_count(), 0);
    assert!(acc.peaks().is_empty());

    let root = acc.root()?;
    let direct_root = compute_mmr_root(0, &[])?;
    assert_eq!(root, direct_root);

    let mut expected_preimage = MMR_ROOT_HASH_PREFIX.to_vec();
    expected_preimage.extend_from_slice(&0u64.to_be_bytes());
    let expected = Hash32::from_bytes(*blake3::hash(&expected_preimage).as_bytes());
    assert_eq!(root, expected);

    // Non-empty peaks with leaf_count = 0 must be rejected.
    let fake_peak = sample_event_hash(1);
    assert!(compute_mmr_root(0, &[fake_peak]).is_err());
    assert!(MmrAccumulator::from_peaks(0, vec![fake_peak]).is_err());

    // Serialization round-trip for leaf_count = 0 is empty bytes.
    let encoded = encode_mmr_peaks(0, &[])?;
    assert!(encoded.is_empty());
    let decoded = decode_mmr_peaks(0, &encoded)?;
    assert!(decoded.is_empty());
    assert!(decode_mmr_peaks(0, fake_peak.as_bytes()).is_err());

    // Building or verifying a proof when leaf_count = 0 must fail.
    assert!(build_mmr_inclusion_proof(&[], 0).is_err());
    Ok(())
}

#[test]
fn peak_count_matches_popcount_and_incremental_resume_is_bit_identical() -> Result<(), DomainError>
{
    let all_leaves = sample_leaves(65);
    let mut full = MmrAccumulator::new();

    for (idx, leaf) in all_leaves.iter().enumerate() {
        full.push_leaf(leaf)?;
        let count = u64::try_from(idx + 1).map_err(|_| DomainError::CborLengthOverflow)?;
        assert_eq!(full.leaf_count(), count);
        assert_eq!(full.peaks().len(), count.count_ones() as usize);
        assert!(full.peaks().len() <= MAX_MMR_PEAKS);

        // Resume from this intermediate checkpoint and append all remaining leaves.
        let encoded = encode_mmr_peaks(full.leaf_count(), full.peaks())?;
        let decoded = decode_mmr_peaks(full.leaf_count(), &encoded)?;
        let mut resumed = MmrAccumulator::from_peaks(full.leaf_count(), decoded)?;
        if let Some(tail) = all_leaves.get((idx + 1)..) {
            for next_leaf in tail {
                resumed.push_leaf(next_leaf)?;
            }
        }
        assert_eq!(resumed.leaf_count(), 65);
        // Compare against a fresh full run over all 65 leaves at boundary points.
        if count == 1 || count == 7 || count == 16 || count == 31 || count == 64 {
            let mut baseline = MmrAccumulator::new();
            for h in &all_leaves {
                baseline.push_leaf(h)?;
            }
            assert_eq!(resumed.peaks(), baseline.peaks());
            assert_eq!(resumed.root()?, baseline.root()?);
        }
    }
    Ok(())
}

#[test]
fn domain_separation_prevents_leaf_node_and_root_confusion() -> Result<(), DomainError> {
    let h = sample_event_hash(42);
    let leaf = hash_mmr_leaf(&h);
    let node = hash_mmr_node(&h, &h);
    let root_one = compute_mmr_root(1, &[leaf])?;

    let mut leaf_pre = MMR_LEAF_HASH_PREFIX.to_vec();
    leaf_pre.extend_from_slice(h.as_bytes());
    assert_eq!(
        leaf,
        Hash32::from_bytes(*blake3::hash(&leaf_pre).as_bytes())
    );

    let mut node_pre = MMR_NODE_HASH_PREFIX.to_vec();
    node_pre.extend_from_slice(h.as_bytes());
    node_pre.extend_from_slice(h.as_bytes());
    assert_eq!(
        node,
        Hash32::from_bytes(*blake3::hash(&node_pre).as_bytes())
    );

    assert_ne!(leaf, h);
    assert_ne!(leaf, node);
    assert_ne!(root_one, leaf);
    Ok(())
}

#[test]
fn inclusion_proofs_succeed_for_every_leaf_across_mountain_shapes() -> Result<(), DomainError> {
    for count in [1u64, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 31, 32] {
        let leaves = sample_leaves(count);
        let mut acc = MmrAccumulator::new();
        for leaf in &leaves {
            acc.push_leaf(leaf)?;
        }
        let expected_root = acc.root()?;

        for idx in 0..count {
            let proof = build_mmr_inclusion_proof(&leaves, idx)?;
            assert_eq!(proof.leaf_index, idx);
            assert_eq!(proof.leaf_count, count);
            assert_eq!(proof.peaks, acc.peaks());

            let target = leaves
                .get(usize::try_from(idx).map_err(|_| DomainError::CborLengthOverflow)?)
                .ok_or(DomainError::MalformedCbor)?;
            verify_mmr_inclusion_proof(&proof, target, &expected_root)?;
        }
    }
    Ok(())
}

#[test]
fn adversarial_mmr_proof_mutations_are_rejected() -> Result<(), DomainError> {
    let leaves = sample_leaves(13);
    let mut acc = MmrAccumulator::new();
    for leaf in &leaves {
        acc.push_leaf(leaf)?;
    }
    let root = acc.root()?;
    let target = leaves.get(5).ok_or(DomainError::MalformedCbor)?;
    let valid_proof = build_mmr_inclusion_proof(&leaves, 5)?;
    verify_mmr_inclusion_proof(&valid_proof, target, &root)?;

    // 1. Forged event_hash fails.
    let forged_hash = sample_event_hash(999);
    assert!(verify_mmr_inclusion_proof(&valid_proof, &forged_hash, &root).is_err());

    // 2. Claiming the same event_hash at a different leaf_index fails.
    let mut wrong_index = valid_proof.clone();
    wrong_index.leaf_index = 4;
    assert!(verify_mmr_inclusion_proof(&wrong_index, target, &root).is_err());

    // 3. Forged peak fails root binding.
    let mut forged_peak = valid_proof.clone();
    if let Some(first_peak) = forged_peak.peaks.first_mut() {
        *first_peak = sample_event_hash(777);
    }
    assert!(verify_mmr_inclusion_proof(&forged_peak, target, &root).is_err());

    // 4. Truncated or extra sibling fails.
    let mut missing_sibling = valid_proof.clone();
    missing_sibling.siblings.pop();
    assert!(verify_mmr_inclusion_proof(&missing_sibling, target, &root).is_err());

    let mut extra_sibling = valid_proof.clone();
    extra_sibling.siblings.push(sample_event_hash(888));
    assert!(verify_mmr_inclusion_proof(&extra_sibling, target, &root).is_err());

    // 5. Wrong leaf_count (truncated or zero) fails.
    let mut wrong_count = valid_proof.clone();
    wrong_count.leaf_count = 12;
    assert!(verify_mmr_inclusion_proof(&wrong_count, target, &root).is_err());

    let mut zero_count = valid_proof.clone();
    zero_count.leaf_count = 0;
    zero_count.peaks.clear();
    assert!(verify_mmr_inclusion_proof(&zero_count, target, &root).is_err());

    // 6. Out-of-bounds leaf_index fails build and verify.
    assert!(build_mmr_inclusion_proof(&leaves, 13).is_err());
    let mut oob = valid_proof;
    oob.leaf_index = 13;
    assert!(verify_mmr_inclusion_proof(&oob, target, &root).is_err());

    Ok(())
}

#[test]
fn decode_mmr_peaks_rejects_malformed_lengths() -> Result<(), DomainError> {
    let leaves = sample_leaves(5); // popcount(5) = 2 peaks = 64 bytes
    let mut acc = MmrAccumulator::new();
    for leaf in &leaves {
        acc.push_leaf(leaf)?;
    }
    let raw = encode_mmr_peaks(5, acc.peaks())?;
    assert_eq!(raw.len(), 64);

    // Truncated by 1 byte.
    let truncated = raw.get(..63).ok_or(DomainError::MalformedCbor)?;
    assert!(decode_mmr_peaks(5, truncated).is_err());

    // Wrong leaf_count for the same bytes (count=4 expects 1 peak = 32 bytes).
    assert!(decode_mmr_peaks(4, &raw).is_err());

    // Extra trailing bytes.
    let mut extended = raw;
    extended.push(0);
    assert!(decode_mmr_peaks(5, &extended).is_err());

    Ok(())
}
