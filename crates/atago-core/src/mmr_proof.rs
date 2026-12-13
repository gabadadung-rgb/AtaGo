//! Logarithmic-size MMR inclusion proof generation and offline verification
//! (Checkpoint Epoch V6 + MMR Peaks, ADR-0168 D4/D5).

use crate::error::DomainError;
use crate::ids::Hash32;
use crate::mmr::{
    compute_mmr_root, hash_mmr_leaf, hash_mmr_node, validate_mmr_peaks, MmrAccumulator,
};

const MAX_U64_BIT_INDEX: u32 = u64::BITS - 1;

/// Self-contained `O(log N)` proof that `event_hash` sits at `leaf_index` in an MMR of
/// `leaf_count` leaves anchored by `mmr_root`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MmrInclusionProof {
    pub leaf_index: u64,
    pub leaf_count: u64,
    pub siblings: Vec<Hash32>,
    pub peaks: Vec<Hash32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TargetMountain {
    peak_idx: usize,
    height: u32,
    offset: u64,
    size: u64,
    local_idx: u64,
}

fn locate_target_mountain(leaf_count: u64, leaf_index: u64) -> Result<TargetMountain, DomainError> {
    if leaf_count == 0 || leaf_index >= leaf_count {
        return Err(DomainError::MalformedCbor);
    }
    let mut offset = 0u64;
    let mut peak_idx = 0usize;
    for bit in (0..=MAX_U64_BIT_INDEX).rev() {
        if ((leaf_count >> bit) & 1) == 0 {
            continue;
        }
        let size = 1u64 << bit;
        let end = offset
            .checked_add(size)
            .ok_or(DomainError::CborLengthOverflow)?;
        if leaf_index < end {
            return Ok(TargetMountain {
                peak_idx,
                height: bit,
                offset,
                size,
                local_idx: leaf_index - offset,
            });
        }
        offset = end;
        peak_idx = peak_idx.saturating_add(1);
    }
    Err(DomainError::MalformedCbor)
}

fn record_sibling_if_needed(
    siblings: &mut [Option<Hash32>],
    height: u32,
    local_idx: u64,
    curr_h: u32,
    curr_start: u64,
    curr_hash: Hash32,
) {
    if curr_h >= height {
        return;
    }
    let wanted_start = ((local_idx >> curr_h) ^ 1) << curr_h;
    if curr_start == wanted_start {
        if let Some(slot) = siblings.get_mut(curr_h as usize) {
            *slot = Some(curr_hash);
        }
    }
}

fn extract_target_mountain_siblings(
    mountain_leaves: &[Hash32],
    height: u32,
    local_idx: u64,
) -> Result<Vec<Hash32>, DomainError> {
    let mut siblings: Vec<Option<Hash32>> = vec![None; height as usize];
    let mut stack: Vec<(u32, Hash32)> = Vec::with_capacity((height as usize).saturating_add(1));

    for (pos, leaf) in mountain_leaves.iter().enumerate() {
        let mut curr_h = 0u32;
        let mut curr_start = u64::try_from(pos).map_err(|_| DomainError::CborLengthOverflow)?;
        let mut curr_hash = hash_mmr_leaf(leaf);

        loop {
            record_sibling_if_needed(
                &mut siblings,
                height,
                local_idx,
                curr_h,
                curr_start,
                curr_hash,
            );
            let same_height = matches!(stack.last(), Some((top_h, _)) if *top_h == curr_h);
            if !same_height {
                stack.push((curr_h, curr_hash));
                break;
            }
            let (_, left_hash) = stack.pop().ok_or(DomainError::MalformedCbor)?;
            let span = 1u64 << curr_h;
            curr_start = curr_start
                .checked_sub(span)
                .ok_or(DomainError::MalformedCbor)?;
            curr_hash = hash_mmr_node(&left_hash, &curr_hash);
            curr_h = curr_h
                .checked_add(1)
                .ok_or(DomainError::CborLengthOverflow)?;
        }
    }

    siblings
        .into_iter()
        .map(|slot| slot.ok_or(DomainError::MalformedCbor))
        .collect()
}

/// Builds an `O(log N)` MMR inclusion proof for `leaf_index` over the ordered tenant `leaves`.
pub fn build_mmr_inclusion_proof(
    leaves: &[Hash32],
    leaf_index: u64,
) -> Result<MmrInclusionProof, DomainError> {
    let leaf_count = u64::try_from(leaves.len()).map_err(|_| DomainError::CborLengthOverflow)?;
    let target = locate_target_mountain(leaf_count, leaf_index)?;

    let mut acc = MmrAccumulator::new();
    for leaf in leaves {
        acc.push_leaf(leaf)?;
    }

    let start = usize::try_from(target.offset).map_err(|_| DomainError::CborLengthOverflow)?;
    let len = usize::try_from(target.size).map_err(|_| DomainError::CborLengthOverflow)?;
    let end = start
        .checked_add(len)
        .ok_or(DomainError::CborLengthOverflow)?;
    let mountain_slice = leaves.get(start..end).ok_or(DomainError::MalformedCbor)?;
    let siblings =
        extract_target_mountain_siblings(mountain_slice, target.height, target.local_idx)?;

    Ok(MmrInclusionProof {
        leaf_index,
        leaf_count,
        siblings,
        peaks: acc.peaks().to_vec(),
    })
}

/// Verifies an MMR inclusion proof completely offline against `expected_root`.
pub fn verify_mmr_inclusion_proof(
    proof: &MmrInclusionProof,
    event_hash: &Hash32,
    expected_root: &Hash32,
) -> Result<(), DomainError> {
    validate_mmr_peaks(proof.leaf_count, &proof.peaks)?;
    let target = locate_target_mountain(proof.leaf_count, proof.leaf_index)?;
    if proof.siblings.len() != target.height as usize {
        return Err(DomainError::MalformedCbor);
    }

    let mut curr = hash_mmr_leaf(event_hash);
    for (level, sibling) in proof.siblings.iter().enumerate() {
        let shift = u32::try_from(level).map_err(|_| DomainError::CborLengthOverflow)?;
        let is_right_child = ((target.local_idx >> shift) & 1) == 1;
        curr = if is_right_child {
            hash_mmr_node(sibling, &curr)
        } else {
            hash_mmr_node(&curr, sibling)
        };
    }

    let claimed_peak = proof
        .peaks
        .get(target.peak_idx)
        .ok_or(DomainError::MalformedCbor)?;
    if *claimed_peak != curr {
        return Err(DomainError::MalformedCbor);
    }

    let computed_root = compute_mmr_root(proof.leaf_count, &proof.peaks)?;
    if computed_root != *expected_root {
        return Err(DomainError::MalformedCbor);
    }
    Ok(())
}
