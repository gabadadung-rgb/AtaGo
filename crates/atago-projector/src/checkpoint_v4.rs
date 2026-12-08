//! V4 sealed epoch checkpoint: wraps V3 and binds the Fase 12B-1B BOM and serial number state
//! (`SPEC-12B1B-008`).

use atago_core::checkpoint_12b1a::EpochCheckpointMasterRow;
use atago_core::checkpoint_12b1b::{compute_checkpoint_snapshot_hash_v4, EpochCheckpointV4State};
use atago_core::ids::Hash32;

use crate::checkpoint::{verify_checkpoint_v3_snapshot, SealedEpochCheckpointV3};
use crate::error::ProjectorError;

/// V4 sealed checkpoint includes the complete V3 state plus BOM and serial number rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedEpochCheckpointV4 {
    pub v3: SealedEpochCheckpointV3,
    pub snapshot_hash_v4: Hash32,
    pub rows: Vec<EpochCheckpointMasterRow>,
}

const DETAIL_V4_INVALID_STATE: &str = "Isi checkpoint V4 tidak valid dan tidak bisa diverifikasi";
const DETAIL_V4_HASH_MISMATCH: &str = "Segel checkpoint V4 tidak cocok dengan isi yang tersimpan";

fn integrity_violation(detail: &str) -> ProjectorError {
    ProjectorError::CheckpointIntegrityViolation {
        detail: detail.to_owned(),
    }
}

/// Verifies a V4 snapshot digest over the verified V3 layer and all Fase 12B-1B rows.
pub fn verify_checkpoint_v4_snapshot(cp: &SealedEpochCheckpointV4) -> Result<(), ProjectorError> {
    verify_checkpoint_v3_snapshot(&cp.v3)?;
    let expected = compute_checkpoint_snapshot_hash_v4(
        &cp.v3.snapshot_hash_v3,
        &EpochCheckpointV4State { rows: &cp.rows },
    )
    .map_err(|_| integrity_violation(DETAIL_V4_INVALID_STATE))?;
    if expected == cp.snapshot_hash_v4 {
        Ok(())
    } else {
        Err(integrity_violation(DETAIL_V4_HASH_MISMATCH))
    }
}

#[cfg(test)]
mod tests {
    use atago_core::checkpoint_12b1a::{
        compute_checkpoint_snapshot_hash_v3, EpochCheckpointV3State,
    };
    use atago_core::checkpoint_12b1b::{
        compute_checkpoint_snapshot_hash_v4, EpochCheckpointV4State, V4_TABLE_ITEM_BOMS,
        V4_TABLE_ITEM_BOM_COMPONENTS, V4_TABLE_SERIAL_NUMBERS,
    };
    use atago_core::constants::{HASH_LEN, UUID_LEN};
    use atago_core::epoch_checkpoint::EpochSnapshotHeader;

    use super::*;
    use crate::checkpoint::{build_sealed_checkpoint_v2_incremental, SealCheckpointParams};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn fixture_v3() -> Result<SealedEpochCheckpointV3, Box<dyn std::error::Error>> {
        let params = SealCheckpointParams {
            tenant_id: [0x31; UUID_LEN],
            epoch_seq: 1,
            frontier_us: 10,
            offline_window_us: 20,
            target_last_server_seq: 0,
            sealed_at_us: 30,
        };
        let v2 = build_sealed_checkpoint_v2_incremental(&params, None, &[])?;
        let base = &v2.base;
        let last_seq = u64::try_from(base.last_server_seq)?;
        let snapshot_hash_v3 = compute_checkpoint_snapshot_hash_v3(
            &EpochSnapshotHeader {
                tenant_id: &base.tenant_id,
                projector_name: &base.projector_name,
                epoch_seq: base.epoch_seq,
                frontier_us: base.frontier_us,
                offline_window_us: base.offline_window_us,
                last_server_seq: last_seq,
            },
            &base.items,
            &base.sales,
            &v2.catalog_entries,
            &v2.cost_entries,
            &v2.journal_events,
            &EpochCheckpointV3State {
                master_rows: &[],
                stock_balances: &[],
                stock_cost_balances: &[],
            },
        )?;
        Ok(SealedEpochCheckpointV3 {
            v2,
            snapshot_hash_v3,
            master_rows: Vec::new(),
            stock_balances: Vec::new(),
            stock_cost_balances: Vec::new(),
        })
    }

    fn seal_v4(
        v3: SealedEpochCheckpointV3,
        rows: Vec<EpochCheckpointMasterRow>,
    ) -> Result<SealedEpochCheckpointV4, Box<dyn std::error::Error>> {
        let snapshot_hash_v4 = compute_checkpoint_snapshot_hash_v4(
            &v3.snapshot_hash_v3,
            &EpochCheckpointV4State { rows: &rows },
        )?;
        Ok(SealedEpochCheckpointV4 {
            v3,
            snapshot_hash_v4,
            rows,
        })
    }

    fn row(table: &str, key: &[u8], body: &[u8]) -> EpochCheckpointMasterRow {
        EpochCheckpointMasterRow {
            table_name: table.to_owned(),
            key: key.to_vec(),
            canonical_row: body.to_vec(),
        }
    }

    fn sample_rows() -> Vec<EpochCheckpointMasterRow> {
        vec![
            row(V4_TABLE_ITEM_BOMS, &[1], b"bom"),
            row(V4_TABLE_ITEM_BOM_COMPONENTS, &[1, 2], b"component"),
            row(V4_TABLE_SERIAL_NUMBERS, &[3], b"serial"),
        ]
    }

    fn is_integrity_error(result: &Result<(), ProjectorError>) -> bool {
        matches!(
            result,
            Err(ProjectorError::CheckpointIntegrityViolation { .. })
        )
    }

    #[test]
    fn fixture_v3_is_a_valid_v3_checkpoint() -> TestResult {
        verify_checkpoint_v3_snapshot(&fixture_v3()?)?;
        Ok(())
    }

    #[test]
    fn v4_verifies_empty_and_populated_state() -> TestResult {
        for rows in [Vec::new(), sample_rows()] {
            let cp = seal_v4(fixture_v3()?, rows)?;
            verify_checkpoint_v4_snapshot(&cp)?;
        }
        Ok(())
    }

    #[test]
    fn v4_rejects_tampered_rows_and_hash() -> TestResult {
        let cp = seal_v4(fixture_v3()?, sample_rows())?;
        verify_checkpoint_v4_snapshot(&cp)?;
        let mut changed = cp.clone();
        changed
            .rows
            .first_mut()
            .ok_or("baris V4 seharusnya ada")?
            .canonical_row = b"x".to_vec();
        assert!(is_integrity_error(&verify_checkpoint_v4_snapshot(&changed)));
        let mut dropped = cp.clone();
        dropped.rows.pop();
        assert!(is_integrity_error(&verify_checkpoint_v4_snapshot(&dropped)));
        let mut bad_hash = cp;
        bad_hash.snapshot_hash_v4 = Hash32::from_bytes([0x5A; HASH_LEN]);
        assert!(is_integrity_error(&verify_checkpoint_v4_snapshot(
            &bad_hash
        )));
        Ok(())
    }

    #[test]
    fn v4_rejects_a_tampered_v3_layer() -> TestResult {
        let cp = seal_v4(fixture_v3()?, sample_rows())?;
        verify_checkpoint_v4_snapshot(&cp)?;
        let mut wrong_v3_hash = cp.clone();
        wrong_v3_hash.v3.snapshot_hash_v3 = Hash32::from_bytes([0x5A; HASH_LEN]);
        assert!(is_integrity_error(&verify_checkpoint_v4_snapshot(
            &wrong_v3_hash
        )));
        let mut extra_master = cp;
        extra_master
            .v3
            .master_rows
            .push(row("locations", &[9], b"x"));
        assert!(is_integrity_error(&verify_checkpoint_v4_snapshot(
            &extra_master
        )));
        Ok(())
    }

    #[test]
    fn v4_rejects_rows_from_foreign_tables() -> TestResult {
        let mut cp = seal_v4(fixture_v3()?, sample_rows())?;
        verify_checkpoint_v4_snapshot(&cp)?;
        cp.rows.push(row("locations", &[9], b"x"));
        assert!(is_integrity_error(&verify_checkpoint_v4_snapshot(&cp)));
        Ok(())
    }
}
