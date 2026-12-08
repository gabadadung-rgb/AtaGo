//! V5 sealed epoch checkpoint: wraps V4 and binds the Fase 12B-2 shift, treasury, and daily
//! close state (`SPEC-12B2-005`).

use atago_core::checkpoint_12b1a::EpochCheckpointMasterRow;
use atago_core::checkpoint_12b2::{compute_checkpoint_snapshot_hash_v5, EpochCheckpointV5State};
use atago_core::ids::Hash32;

use crate::checkpoint_v4::{verify_checkpoint_v4_snapshot, SealedEpochCheckpointV4};
use crate::error::ProjectorError;

/// V5 sealed checkpoint includes the complete V4 state plus the Fase 12B-2 rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedEpochCheckpointV5 {
    pub v4: SealedEpochCheckpointV4,
    pub snapshot_hash_v5: Hash32,
    pub rows: Vec<EpochCheckpointMasterRow>,
}

const DETAIL_V5_INVALID_STATE: &str = "Isi checkpoint V5 tidak valid dan tidak bisa diverifikasi";
const DETAIL_V5_HASH_MISMATCH: &str = "Segel checkpoint V5 tidak cocok dengan isi yang tersimpan";

fn integrity_violation(detail: &str) -> ProjectorError {
    ProjectorError::CheckpointIntegrityViolation {
        detail: detail.to_owned(),
    }
}

/// Verifies a V5 snapshot digest over the verified V4 layer and all Fase 12B-2 rows.
pub fn verify_checkpoint_v5_snapshot(cp: &SealedEpochCheckpointV5) -> Result<(), ProjectorError> {
    verify_checkpoint_v4_snapshot(&cp.v4)?;
    let expected = compute_checkpoint_snapshot_hash_v5(
        &cp.v4.snapshot_hash_v4,
        &EpochCheckpointV5State { rows: &cp.rows },
    )
    .map_err(|_| integrity_violation(DETAIL_V5_INVALID_STATE))?;
    if expected == cp.snapshot_hash_v5 {
        Ok(())
    } else {
        Err(integrity_violation(DETAIL_V5_HASH_MISMATCH))
    }
}
