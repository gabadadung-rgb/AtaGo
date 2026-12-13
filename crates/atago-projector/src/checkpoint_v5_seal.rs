//! Seal and load entry points for V5 epoch checkpoints (`SPEC-12B2-005`).
//! A V5 header whose layers cannot be verified is a hard integrity error: readers never fall
//! back to an older version once a V5 hash exists (same rule as errata E-073 for V4).

use atago_core::checkpoint_12b2::{compute_checkpoint_snapshot_hash_v5, EpochCheckpointV5State};
use atago_core::constants::UUID_LEN;
use postgres::{Client, Transaction};

use crate::checkpoint_header::CheckpointV6Header;
use crate::checkpoint_v4_seal::{
    build_v4_from_v3_and_live, hash32_from_bytes, load_latest_checkpoint_v4_in_tx,
    persist_v4_checkpoint,
};
use crate::checkpoint_v5::{verify_checkpoint_v5_snapshot, SealedEpochCheckpointV5};
use crate::checkpoint_v5_capture::capture_live_v5_rows;
use crate::checkpoint_v5_store::{load_v5_rows, persist_v5_rows};
use crate::error::{map_pg_error, ProjectorError};
use crate::pncounter::PROJECTOR_NAME_POS_M1;
use crate::worker::{begin_projector_snapshot_tx, build_next_v2_in_tx, build_v3_from_v2_and_live};

const SQL_LATEST_V5_HEADER: &str = "SELECT epoch_seq, snapshot_hash_v5 \
     FROM atago.projection_epoch_checkpoints \
     WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND projector_name = $2 \
     ORDER BY epoch_seq DESC LIMIT 1";

const DETAIL_V5_HASH_FAILED: &str = "Segel checkpoint V5 gagal dihitung";
const DETAIL_V5_LAYER_MISSING: &str = "Checkpoint V5 tidak memiliki lapisan V4 yang lengkap";
const DETAIL_V5_EPOCH_MISMATCH: &str = "Lapisan V4 dan baris V5 berasal dari epoch yang berbeda";

fn integrity_violation(detail: &str) -> ProjectorError {
    ProjectorError::CheckpointIntegrityViolation {
        detail: detail.to_owned(),
    }
}

pub(crate) fn build_v5_from_v4_and_live(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    v4: crate::checkpoint_v4::SealedEpochCheckpointV4,
) -> Result<SealedEpochCheckpointV5, ProjectorError> {
    let rows = capture_live_v5_rows(tx, tenant_bytes)?;
    let snapshot_hash_v5 = compute_checkpoint_snapshot_hash_v5(
        &v4.snapshot_hash_v4,
        &EpochCheckpointV5State { rows: &rows },
    )
    .map_err(|_| integrity_violation(DETAIL_V5_HASH_FAILED))?;
    let cp = SealedEpochCheckpointV5 {
        v4,
        snapshot_hash_v5,
        rows,
    };
    verify_checkpoint_v5_snapshot(&cp)?;
    Ok(cp)
}

pub(crate) fn persist_v5_checkpoint(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    cp: &SealedEpochCheckpointV5,
    v6: Option<CheckpointV6Header<'_>>,
) -> Result<(), ProjectorError> {
    persist_v4_checkpoint(tx, tenant_bytes, &cp.v4, Some(&cp.snapshot_hash_v5), v6)?;
    let base = &cp.v4.v3.v2.base;
    let epoch = i64::try_from(base.epoch_seq).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    persist_v5_rows(tx, tenant_bytes, &base.projector_name, epoch, &cp.rows)
}

pub(crate) fn load_latest_checkpoint_v5_in_tx(
    tx: &mut Transaction<'_>,
    tenant_id: &[u8; UUID_LEN],
) -> Result<Option<SealedEpochCheckpointV5>, ProjectorError> {
    let tenant_bytes: &[u8] = tenant_id;
    let Some(hdr) = tx
        .query_opt(
            SQL_LATEST_V5_HEADER,
            &[&tenant_bytes, &PROJECTOR_NAME_POS_M1],
        )
        .map_err(|e| map_pg_error(&e))?
    else {
        return Ok(None);
    };
    let epoch: i64 = hdr
        .try_get(0)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let raw: Option<Vec<u8>> = hdr
        .try_get(1)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let Some(raw) = raw else {
        return Ok(None);
    };
    let snapshot_hash_v5 = hash32_from_bytes(raw)?;
    let Some(v4) = load_latest_checkpoint_v4_in_tx(tx, tenant_id)? else {
        return Err(integrity_violation(DETAIL_V5_LAYER_MISSING));
    };
    if i64::try_from(v4.v3.v2.base.epoch_seq).ok() != Some(epoch) {
        return Err(integrity_violation(DETAIL_V5_EPOCH_MISMATCH));
    }
    let rows = load_v5_rows(tx, tenant_bytes, &v4.v3.v2.base.projector_name, epoch)?;
    let cp = SealedEpochCheckpointV5 {
        v4,
        snapshot_hash_v5,
        rows,
    };
    verify_checkpoint_v5_snapshot(&cp)?;
    Ok(Some(cp))
}

/// Loads and verifies the latest V5 sealed epoch checkpoint for `tenant_id`, if one exists.
/// Reads in one `REPEATABLE READ` snapshot so the header, V4 layer, and V5 rows agree.
pub fn load_latest_epoch_checkpoint_v5(
    client: &mut Client,
    session_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
) -> Result<Option<SealedEpochCheckpointV5>, ProjectorError> {
    let mut tx = begin_projector_snapshot_tx(client, session_id, tenant_id)?;
    let cp = load_latest_checkpoint_v5_in_tx(&mut tx, tenant_id)?;
    tx.commit().map_err(|e| map_pg_error(&e))?;
    Ok(cp)
}

/// Seals the next monotonic V5 epoch checkpoint (V4 layer plus shift, treasury, and close state).
pub fn seal_projection_epoch_checkpoint_v5(
    client: &mut Client,
    session_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
    now_us: i64,
    offline_window_us: i64,
) -> Result<Option<SealedEpochCheckpointV5>, ProjectorError> {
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
    let cp = build_v5_from_v4_and_live(&mut tx, tenant_bytes, v4)?;
    persist_v5_checkpoint(&mut tx, tenant_bytes, &cp, None)?;
    tx.commit().map_err(|e| map_pg_error(&e))?;
    Ok(Some(cp))
}
