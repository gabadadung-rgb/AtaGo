//! Seal and load entry points for V4 epoch checkpoints (`SPEC-12B1B-008`).
//! A V4 header whose layers cannot be verified is a hard integrity error: readers never fall
//! back to an older version once a V4 hash exists (errata E-073).

use atago_core::checkpoint_12b1b::{compute_checkpoint_snapshot_hash_v4, EpochCheckpointV4State};
use atago_core::constants::{HASH_LEN, UUID_LEN};
use atago_core::ids::Hash32;
use postgres::{Client, Transaction};

use crate::checkpoint::SealedEpochCheckpointV3;
use crate::checkpoint_header::{CheckpointHashes, CheckpointV6Header};
use crate::checkpoint_v3_store::persist_v3_state;
use crate::checkpoint_v4::{verify_checkpoint_v4_snapshot, SealedEpochCheckpointV4};
use crate::checkpoint_v4_capture::capture_live_v4_rows;
use crate::checkpoint_v4_store::{load_v4_rows, persist_v4_rows};
use crate::error::{map_pg_error, ProjectorError};
use crate::pncounter::PROJECTOR_NAME_POS_M1;
use crate::worker::{
    begin_projector_snapshot_tx, begin_projector_tx, build_next_v2_in_tx,
    build_v3_from_v2_and_live, insert_v1_checkpoint_rows, load_latest_checkpoint_v3_in_tx,
    persist_v2_child_rows,
};

const SQL_LATEST_V4_HASH: &str = "SELECT snapshot_hash_v4 \
     FROM atago.projection_epoch_checkpoints \
     WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND projector_name = $2 \
     ORDER BY epoch_seq DESC LIMIT 1";

const DETAIL_V4_HASH_FAILED: &str = "Segel checkpoint V4 gagal dihitung";
const DETAIL_V4_LAYER_MISSING: &str = "Checkpoint V4 tidak memiliki lapisan V3 yang lengkap";

fn integrity_violation(detail: &str) -> ProjectorError {
    ProjectorError::CheckpointIntegrityViolation {
        detail: detail.to_owned(),
    }
}

pub(crate) fn build_v4_from_v3_and_live(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    v3: SealedEpochCheckpointV3,
) -> Result<SealedEpochCheckpointV4, ProjectorError> {
    let rows = capture_live_v4_rows(tx, tenant_bytes)?;
    let snapshot_hash_v4 = compute_checkpoint_snapshot_hash_v4(
        &v3.snapshot_hash_v3,
        &EpochCheckpointV4State { rows: &rows },
    )
    .map_err(|_| integrity_violation(DETAIL_V4_HASH_FAILED))?;
    let cp = SealedEpochCheckpointV4 {
        v3,
        snapshot_hash_v4,
        rows,
    };
    verify_checkpoint_v4_snapshot(&cp)?;
    Ok(cp)
}

pub(crate) fn persist_v4_checkpoint(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    cp: &SealedEpochCheckpointV4,
    v5: Option<&Hash32>,
    v6: Option<CheckpointV6Header<'_>>,
) -> Result<(), ProjectorError> {
    let v2 = &cp.v3.v2;
    let hashes = CheckpointHashes {
        v2: Some(&v2.snapshot_hash_v2),
        v3: Some(&cp.v3.snapshot_hash_v3),
        v4: Some(&cp.snapshot_hash_v4),
        v5,
        v6,
    };
    let epoch = insert_v1_checkpoint_rows(tx, tenant_bytes, &v2.base, hashes)?;
    persist_v2_child_rows(tx, tenant_bytes, epoch, v2)?;
    persist_v3_state(tx, tenant_bytes, &v2.base.projector_name, epoch, &cp.v3)?;
    persist_v4_rows(tx, tenant_bytes, &v2.base.projector_name, epoch, &cp.rows)
}

pub(crate) fn hash32_from_bytes(raw: Vec<u8>) -> Result<Hash32, ProjectorError> {
    <[u8; HASH_LEN]>::try_from(raw)
        .map(Hash32::from_bytes)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)
}

pub(crate) fn load_latest_checkpoint_v4_in_tx(
    tx: &mut Transaction<'_>,
    tenant_id: &[u8; UUID_LEN],
) -> Result<Option<SealedEpochCheckpointV4>, ProjectorError> {
    let tenant_bytes: &[u8] = tenant_id;
    let Some(hdr) = tx
        .query_opt(SQL_LATEST_V4_HASH, &[&tenant_bytes, &PROJECTOR_NAME_POS_M1])
        .map_err(|e| map_pg_error(&e))?
    else {
        return Ok(None);
    };
    let raw: Option<Vec<u8>> = hdr
        .try_get(0)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let Some(raw) = raw else {
        return Ok(None);
    };
    let snapshot_hash_v4 = hash32_from_bytes(raw)?;
    let Some(v3) = load_latest_checkpoint_v3_in_tx(tx, tenant_id)? else {
        return Err(integrity_violation(DETAIL_V4_LAYER_MISSING));
    };
    let epoch =
        i64::try_from(v3.v2.base.epoch_seq).map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    let rows = load_v4_rows(tx, tenant_bytes, &v3.v2.base.projector_name, epoch)?;
    let cp = SealedEpochCheckpointV4 {
        v3,
        snapshot_hash_v4,
        rows,
    };
    verify_checkpoint_v4_snapshot(&cp)?;
    Ok(Some(cp))
}

/// Loads and verifies the latest V4 sealed epoch checkpoint for `tenant_id`, if one exists.
pub fn load_latest_epoch_checkpoint_v4(
    client: &mut Client,
    session_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
) -> Result<Option<SealedEpochCheckpointV4>, ProjectorError> {
    let mut tx = begin_projector_tx(client, session_id, tenant_id)?;
    let cp = load_latest_checkpoint_v4_in_tx(&mut tx, tenant_id)?;
    tx.commit().map_err(|e| map_pg_error(&e))?;
    Ok(cp)
}

/// Seals the next monotonic V4 epoch checkpoint (V3 layer plus BOM and serial number state).
pub fn seal_projection_epoch_checkpoint_v4(
    client: &mut Client,
    session_id: &[u8; UUID_LEN],
    tenant_id: &[u8; UUID_LEN],
    now_us: i64,
    offline_window_us: i64,
) -> Result<Option<SealedEpochCheckpointV4>, ProjectorError> {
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
    let cp = build_v4_from_v3_and_live(&mut tx, tenant_bytes, v3)?;
    persist_v4_checkpoint(&mut tx, tenant_bytes, &cp, None, None)?;
    tx.commit().map_err(|e| map_pg_error(&e))?;
    Ok(Some(cp))
}
