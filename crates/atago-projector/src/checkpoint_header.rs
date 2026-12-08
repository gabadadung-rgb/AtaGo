//! Header row insertion for sealed epoch checkpoints, including the V4 downgrade guard
//! (`SPEC-12B1B-008`).

use atago_core::ids::Hash32;
use postgres::Transaction;

use crate::checkpoint::SealedEpochCheckpoint;
use crate::error::{map_pg_error, ProjectorError};

const SQL_HAS_V4_HEADER: &str = "SELECT EXISTS ( \
     SELECT 1 FROM atago.projection_epoch_checkpoints \
     WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND projector_name = $2 \
       AND snapshot_hash_v4 IS NOT NULL)";

const SQL_INSERT_HEADER: &str = "INSERT INTO atago.projection_epoch_checkpoints ( \
         tenant_id, projector_name, epoch_seq, frontier_us, offline_window_us, \
         last_server_seq, snapshot_hash, sealed_at_us, snapshot_hash_v2, snapshot_hash_v3, \
         snapshot_hash_v4 \
     ) VALUES ( \
         encode($1::bytea, 'hex')::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11 \
     )";

const DETAIL_V4_DOWNGRADE: &str =
    "Checkpoint V4 sudah pernah tersegel; penyegelan berikutnya harus memakai V4";

/// Snapshot hashes of the layers a sealer binds; a layer the sealer does not know stays `None`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CheckpointHashes<'a> {
    pub v2: Option<&'a Hash32>,
    pub v3: Option<&'a Hash32>,
    pub v4: Option<&'a Hash32>,
}

/// Refuses a V1-V3 seal once the tenant already holds a V4 header (no silent downgrade).
fn reject_downgrade(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    projector_name: &str,
    hashes: &CheckpointHashes<'_>,
) -> Result<(), ProjectorError> {
    if hashes.v4.is_some() {
        return Ok(());
    }
    let has_v4: bool = tx
        .query_one(SQL_HAS_V4_HEADER, &[&tenant_bytes, &projector_name])
        .map_err(|e| map_pg_error(&e))?
        .try_get(0)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)?;
    if has_v4 {
        return Err(ProjectorError::CheckpointIntegrityViolation {
            detail: DETAIL_V4_DOWNGRADE.to_owned(),
        });
    }
    Ok(())
}

/// Inserts the checkpoint header row carrying the given layer hashes.
pub(crate) fn insert_checkpoint_header(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    base: &SealedEpochCheckpoint,
    epoch_seq: i64,
    hashes: CheckpointHashes<'_>,
) -> Result<(), ProjectorError> {
    reject_downgrade(tx, tenant_bytes, &base.projector_name, &hashes)?;
    let hash_bytes: &[u8] = base.snapshot_hash.as_bytes();
    let hash_v2: Option<&[u8]> = hashes.v2.map(|h| h.as_bytes().as_slice());
    let hash_v3: Option<&[u8]> = hashes.v3.map(|h| h.as_bytes().as_slice());
    let hash_v4: Option<&[u8]> = hashes.v4.map(|h| h.as_bytes().as_slice());
    tx.execute(
        SQL_INSERT_HEADER,
        &[
            &tenant_bytes,
            &base.projector_name,
            &epoch_seq,
            &base.frontier_us,
            &base.offline_window_us,
            &base.last_server_seq,
            &hash_bytes,
            &base.sealed_at_us,
            &hash_v2,
            &hash_v3,
            &hash_v4,
        ],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}
