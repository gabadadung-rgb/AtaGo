//! Seal and load entry points for V6 + MMR epoch checkpoints (ADR-0168 D1..D5, D13;
//! SPEC-12B3-009, SPEC-12B3-035).
//!
//! Handles empty tenants (`leaf_count = 0`), V5 -> first V6 transition (full MMR catch-up from
//! seq 0), and V6 -> next V6 incremental MMR append.

use atago_core::checkpoint_12b3::{compute_checkpoint_snapshot_hash_v6, EpochCheckpointV6State};
use atago_core::constants::UUID_LEN;
use atago_core::ids::Hash32;
use atago_core::mmr::{compute_mmr_root, decode_mmr_peaks, encode_mmr_peaks, MmrAccumulator};
use postgres::{Client, Transaction};

use crate::checkpoint_header::CheckpointV6Header;
use crate::checkpoint_v4_seal::{build_v4_from_v3_and_live, hash32_from_bytes};
use crate::checkpoint_v5::SealedEpochCheckpointV5;
use crate::checkpoint_v5_seal::{
    build_v5_from_v4_and_live, load_latest_checkpoint_v5_in_tx, persist_v5_checkpoint,
};
use crate::checkpoint_v6::{verify_checkpoint_v6_snapshot, SealedEpochCheckpointV6};
use crate::checkpoint_v6_append_capture::capture_v6_append_digests;
use crate::checkpoint_v6_capture::capture_live_v6_rows;
use crate::checkpoint_v6_store::{load_v6_rows, persist_v6_rows};
use crate::error::{map_pg_error, ProjectorError};
use crate::pncounter::PROJECTOR_NAME_POS_M1;
use crate::worker::{begin_projector_snapshot_tx, build_next_v2_in_tx, build_v3_from_v2_and_live};

const SQL_LATEST_V6_HEADER: &str = "SELECT epoch_seq, last_server_seq, snapshot_hash_v6, \
     mmr_leaf_count, mmr_root, mmr_peaks \
     FROM atago.projection_epoch_checkpoints \
     WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND projector_name = $2 \
     ORDER BY epoch_seq DESC LIMIT 1";

const SQL_LEDGER_HASHES_RANGE: &str = "SELECT event_hash \
     FROM atago.append_only_ledger \
     WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
       AND seq > $2 AND seq <= $3 \
     ORDER BY seq ASC";

const DETAIL_V6_HASH_FAILED: &str = "Segel checkpoint V6 gagal dihitung";
const DETAIL_V6_MMR_FAILED: &str = "Akumulator MMR checkpoint V6 tidak konsisten";
const DETAIL_V6_LAYER_MISSING: &str = "Checkpoint V6 tidak memiliki lapisan V5 yang lengkap";
const DETAIL_V6_EPOCH_MISMATCH: &str = "Lapisan V5 dan header V6 berasal dari epoch yang berbeda";

fn integrity_violation(detail: &str) -> ProjectorError {
    ProjectorError::CheckpointIntegrityViolation {
        detail: detail.to_owned(),
    }
}

fn resume_or_init_mmr(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    target_last_seq: i64,
) -> Result<(i64, MmrAccumulator), ProjectorError> {
    let Some(prev) = tx
        .query_opt(
            SQL_LATEST_V6_HEADER,
            &[&tenant_bytes, &PROJECTOR_NAME_POS_M1],
        )
        .map_err(|e| map_pg_error(&e))?
    else {
        return Ok((0, MmrAccumulator::new()));
    };
    let prev_v6: Option<Vec<u8>> = prev
        .try_get(2)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    if prev_v6.is_none() {
        return Ok((0, MmrAccumulator::new()));
    }
    let prev_seq: i64 = prev
        .try_get(1)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    if target_last_seq < prev_seq {
        return Err(integrity_violation(DETAIL_V6_MMR_FAILED));
    }
    let prev_leaf_i64: Option<i64> = prev
        .try_get(3)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let prev_root_raw: Option<Vec<u8>> = prev
        .try_get(4)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let prev_peaks_raw: Option<Vec<u8>> = prev
        .try_get(5)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let (Some(leaf_i64), Some(root_raw), Some(peaks_raw)) =
        (prev_leaf_i64, prev_root_raw, prev_peaks_raw)
    else {
        return Err(integrity_violation(DETAIL_V6_MMR_FAILED));
    };
    let leaf_count =
        u64::try_from(leaf_i64).map_err(|_| integrity_violation(DETAIL_V6_MMR_FAILED))?;
    let prev_root = hash32_from_bytes(root_raw)?;
    let prev_peaks = decode_mmr_peaks(leaf_count, &peaks_raw)
        .map_err(|_| integrity_violation(DETAIL_V6_MMR_FAILED))?;
    let expected_root = compute_mmr_root(leaf_count, &prev_peaks)
        .map_err(|_| integrity_violation(DETAIL_V6_MMR_FAILED))?;
    if expected_root != prev_root {
        return Err(integrity_violation(DETAIL_V6_MMR_FAILED));
    }
    let acc = MmrAccumulator::from_peaks(leaf_count, prev_peaks)
        .map_err(|_| integrity_violation(DETAIL_V6_MMR_FAILED))?;
    Ok((prev_seq, acc))
}

fn advance_mmr_in_tx(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    target_last_seq: i64,
) -> Result<(u64, Hash32, Vec<Hash32>), ProjectorError> {
    let (from_seq, mut acc) = resume_or_init_mmr(tx, tenant_bytes, target_last_seq)?;
    let hash_rows = tx
        .query(
            SQL_LEDGER_HASHES_RANGE,
            &[&tenant_bytes, &from_seq, &target_last_seq],
        )
        .map_err(|e| map_pg_error(&e))?;
    for row in &hash_rows {
        let raw: Vec<u8> = row
            .try_get(0)
            .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
        let event_hash = hash32_from_bytes(raw)?;
        acc.push_leaf(&event_hash)
            .map_err(|_| integrity_violation(DETAIL_V6_MMR_FAILED))?;
    }
    let root = acc
        .root()
        .map_err(|_| integrity_violation(DETAIL_V6_MMR_FAILED))?;
    Ok((acc.leaf_count(), root, acc.peaks().to_vec()))
}

fn build_v6_from_v5_and_live(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    v5: SealedEpochCheckpointV5,
) -> Result<SealedEpochCheckpointV6, ProjectorError> {
    let last_server_seq = v5.v4.v3.v2.base.last_server_seq;
    let (mmr_leaf_count, mmr_root, mmr_peaks) =
        advance_mmr_in_tx(tx, tenant_bytes, last_server_seq)?;
    let rows = capture_live_v6_rows(tx, tenant_bytes)?;
    let append_digests = capture_v6_append_digests(tx, tenant_bytes, last_server_seq)?;
    let snapshot_hash_v6 = compute_checkpoint_snapshot_hash_v6(
        &v5.snapshot_hash_v5,
        &EpochCheckpointV6State {
            rows: &rows,
            append_digests: &append_digests,
            mmr_leaf_count,
            mmr_peaks: &mmr_peaks,
        },
    )
    .map_err(|_| integrity_violation(DETAIL_V6_HASH_FAILED))?;
    let cp = SealedEpochCheckpointV6 {
        v5,
        snapshot_hash_v6,
        rows,
        append_digests,
        mmr_leaf_count,
        mmr_root,
        mmr_peaks,
    };
    verify_checkpoint_v6_snapshot(&cp)?;
    Ok(cp)
}

fn persist_v6_checkpoint(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    cp: &SealedEpochCheckpointV6,
) -> Result<(), ProjectorError> {
    let leaf_i64 =
        i64::try_from(cp.mmr_leaf_count).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let peaks_raw = encode_mmr_peaks(cp.mmr_leaf_count, &cp.mmr_peaks)
        .map_err(|_| integrity_violation(DETAIL_V6_MMR_FAILED))?;
    let v6_hdr = CheckpointV6Header {
        snapshot_hash_v6: &cp.snapshot_hash_v6,
        mmr_leaf_count: leaf_i64,
        mmr_root: &cp.mmr_root,
        mmr_peaks: &peaks_raw,
    };
    persist_v5_checkpoint(tx, tenant_bytes, &cp.v5, Some(v6_hdr))?;
    let base = &cp.v5.v4.v3.v2.base;
    let epoch = i64::try_from(base.epoch_seq).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    persist_v6_rows(tx, tenant_bytes, &base.projector_name, epoch, &cp.rows)
}

fn load_latest_checkpoint_v6_in_tx(
    tx: &mut Transaction<'_>,
    tenant_id: &[u8; UUID_LEN],
) -> Result<Option<SealedEpochCheckpointV6>, ProjectorError> {
    let tenant_bytes: &[u8] = tenant_id;
    let Some(hdr) = tx
        .query_opt(
            SQL_LATEST_V6_HEADER,
            &[&tenant_bytes, &PROJECTOR_NAME_POS_M1],
        )
        .map_err(|e| map_pg_error(&e))?
    else {
        return Ok(None);
    };
    let epoch: i64 = hdr
        .try_get(0)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let last_server_seq: i64 = hdr
        .try_get(1)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let raw_v6: Option<Vec<u8>> = hdr
        .try_get(2)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let Some(raw_v6) = raw_v6 else {
        return Ok(None);
    };
    let snapshot_hash_v6 = hash32_from_bytes(raw_v6)?;
    let leaf_i64: i64 = hdr
        .try_get::<_, Option<i64>>(3)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?
        .ok_or_else(|| integrity_violation(DETAIL_V6_MMR_FAILED))?;
    let mmr_leaf_count =
        u64::try_from(leaf_i64).map_err(|_| integrity_violation(DETAIL_V6_MMR_FAILED))?;
    let root_raw: Vec<u8> = hdr
        .try_get::<_, Option<Vec<u8>>>(4)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?
        .ok_or_else(|| integrity_violation(DETAIL_V6_MMR_FAILED))?;
    let mmr_root = hash32_from_bytes(root_raw)?;
    let peaks_raw: Vec<u8> = hdr
        .try_get::<_, Option<Vec<u8>>>(5)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?
        .ok_or_else(|| integrity_violation(DETAIL_V6_MMR_FAILED))?;
    let mmr_peaks = decode_mmr_peaks(mmr_leaf_count, &peaks_raw)
        .map_err(|_| integrity_violation(DETAIL_V6_MMR_FAILED))?;

    let Some(v5) = load_latest_checkpoint_v5_in_tx(tx, tenant_id)? else {
        return Err(integrity_violation(DETAIL_V6_LAYER_MISSING));
    };
    if i64::try_from(v5.v4.v3.v2.base.epoch_seq).ok() != Some(epoch) {
        return Err(integrity_violation(DETAIL_V6_EPOCH_MISMATCH));
    }
    let rows = load_v6_rows(tx, tenant_bytes, &v5.v4.v3.v2.base.projector_name, epoch)?;
    let append_digests = capture_v6_append_digests(tx, tenant_bytes, last_server_seq)?;
    let cp = SealedEpochCheckpointV6 {
        v5,
        snapshot_hash_v6,
        rows,
        append_digests,
        mmr_leaf_count,
        mmr_root,
        mmr_peaks,
    };
    verify_checkpoint_v6_snapshot(&cp)?;
    Ok(Some(cp))
}

/// Loads and verifies the latest V6 + MMR sealed epoch checkpoint for `tenant_id`, if one exists.
pub fn load_latest_epoch_checkpoint_v6(
    client: &mut Client,
    session_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
) -> Result<Option<SealedEpochCheckpointV6>, ProjectorError> {
    let mut tx = begin_projector_snapshot_tx(client, session_id, tenant_id)?;
    let cp = load_latest_checkpoint_v6_in_tx(&mut tx, tenant_id)?;
    tx.commit().map_err(|e| map_pg_error(&e))?;
    Ok(cp)
}

/// Seals the next monotonic V6 + MMR epoch checkpoint (V5 layer plus all 14 Fase 12B-3 tables
/// and the tenant ledger MMR accumulator).
pub fn seal_projection_epoch_checkpoint_v6(
    client: &mut Client,
    session_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
    now_us: i64,
    offline_window_us: i64,
) -> Result<Option<SealedEpochCheckpointV6>, ProjectorError> {
    if now_us < 0 || offline_window_us < 0 {
        return Err(ProjectorError::InvalidDatabaseValue);
    }
    let mut tx = begin_projector_snapshot_tx(client, session_id, tenant_id)?;
    let tenant_bytes: &[u8] = tenant_id;
    let Some(new_v2) = build_next_v2_in_tx(&mut tx, tenant_id, now_us, offline_window_us)? else {
        tx.commit().map_err(|e| map_pg_error(&e))?;
        return Ok(None);
    };
    let v3 = build_v3_from_v2_and_live(&mut tx, tenant_bytes, new_v2)?;
    let v4 = build_v4_from_v3_and_live(&mut tx, tenant_bytes, v3)?;
    let v5 = build_v5_from_v4_and_live(&mut tx, tenant_bytes, v4)?;
    let cp = build_v6_from_v5_and_live(&mut tx, tenant_bytes, v5)?;
    persist_v6_checkpoint(&mut tx, tenant_bytes, &cp)?;
    tx.commit().map_err(|e| map_pg_error(&e))?;
    Ok(Some(cp))
}
