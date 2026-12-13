//! V6 sealed epoch checkpoint: wraps V5 and binds the 7 mutable Fase 12B-3 tables, the 7
//! immutable append-only Fase 12B-3 tables via streaming digests, and the tenant MMR peaks
//! (ADR-0168 D1..D5; SPEC-12B3-009, SPEC-12B3-035).

use atago_core::checkpoint_12b1a::EpochCheckpointMasterRow;
use atago_core::checkpoint_12b3::{
    compute_checkpoint_snapshot_hash_v6, EpochCheckpointV6AppendDigests, EpochCheckpointV6State,
};
use atago_core::ids::Hash32;
use atago_core::mmr::compute_mmr_root;

use crate::checkpoint_v5::{verify_checkpoint_v5_snapshot, SealedEpochCheckpointV5};
use crate::error::ProjectorError;

/// V6 sealed checkpoint includes the complete V5 state, 7 mutable V6 rows, 7 append-only
/// digests, and the verified MMR accumulator state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedEpochCheckpointV6 {
    pub v5: SealedEpochCheckpointV5,
    pub snapshot_hash_v6: Hash32,
    pub rows: Vec<EpochCheckpointMasterRow>,
    pub append_digests: EpochCheckpointV6AppendDigests,
    pub mmr_leaf_count: u64,
    pub mmr_root: Hash32,
    pub mmr_peaks: Vec<Hash32>,
}

const DETAIL_V6_INVALID_STATE: &str = "Isi checkpoint V6 tidak valid dan tidak bisa diverifikasi";
const DETAIL_V6_MMR_MISMATCH: &str = "Akar MMR checkpoint V6 tidak cocok dengan puncak tersimpan";
const DETAIL_V6_HASH_MISMATCH: &str = "Segel checkpoint V6 tidak cocok dengan isi yang tersimpan";

fn integrity_violation(detail: &str) -> ProjectorError {
    ProjectorError::CheckpointIntegrityViolation {
        detail: detail.to_owned(),
    }
}

/// Verifies a V6 snapshot digest over the verified V5 layer, 7 mutable rows, 7 append-only
/// table digests, and MMR root/peaks.
pub fn verify_checkpoint_v6_snapshot(cp: &SealedEpochCheckpointV6) -> Result<(), ProjectorError> {
    verify_checkpoint_v5_snapshot(&cp.v5)?;
    let expected_mmr_root = compute_mmr_root(cp.mmr_leaf_count, &cp.mmr_peaks)
        .map_err(|_| integrity_violation(DETAIL_V6_INVALID_STATE))?;
    if expected_mmr_root != cp.mmr_root {
        return Err(integrity_violation(DETAIL_V6_MMR_MISMATCH));
    }
    let expected = compute_checkpoint_snapshot_hash_v6(
        &cp.v5.snapshot_hash_v5,
        &EpochCheckpointV6State {
            rows: &cp.rows,
            append_digests: &cp.append_digests,
            mmr_leaf_count: cp.mmr_leaf_count,
            mmr_peaks: &cp.mmr_peaks,
        },
    )
    .map_err(|_| integrity_violation(DETAIL_V6_INVALID_STATE))?;
    if expected == cp.snapshot_hash_v6 {
        Ok(())
    } else {
        Err(integrity_violation(DETAIL_V6_HASH_MISMATCH))
    }
}
