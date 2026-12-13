//! Header row insertion for sealed epoch checkpoints, including the downgrade guards of the
//! V4 and V5 layers (`SPEC-12B1B-008`, `SPEC-12B2-005`).

use atago_core::ids::Hash32;
use postgres::Transaction;

use crate::checkpoint::SealedEpochCheckpoint;
use crate::error::{map_pg_error, ProjectorError};

const SQL_HAS_V4_HEADER: &str = "SELECT EXISTS ( \
     SELECT 1 FROM atago.projection_epoch_checkpoints \
     WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND projector_name = $2 \
       AND snapshot_hash_v4 IS NOT NULL)";

const SQL_HAS_V5_HEADER: &str = "SELECT EXISTS ( \
     SELECT 1 FROM atago.projection_epoch_checkpoints \
     WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND projector_name = $2 \
       AND snapshot_hash_v5 IS NOT NULL)";

const SQL_HAS_V6_HEADER: &str = "SELECT EXISTS ( \
     SELECT 1 FROM atago.projection_epoch_checkpoints \
     WHERE tenant_id = encode($1::bytea, 'hex')::uuid AND projector_name = $2 \
       AND snapshot_hash_v6 IS NOT NULL)";

const SQL_INSERT_HEADER: &str = "INSERT INTO atago.projection_epoch_checkpoints ( \
         tenant_id, projector_name, epoch_seq, frontier_us, offline_window_us, \
         last_server_seq, snapshot_hash, sealed_at_us, snapshot_hash_v2, snapshot_hash_v3, \
         snapshot_hash_v4, snapshot_hash_v5, snapshot_hash_v6, mmr_leaf_count, mmr_root, \
         mmr_peaks \
     ) VALUES ( \
         encode($1::bytea, 'hex')::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, \
         $13, $14, $15, $16 \
     )";

const DETAIL_V4_DOWNGRADE: &str =
    "Checkpoint V4 sudah pernah tersegel; penyegelan berikutnya harus memakai V4 atau lebih baru";
const DETAIL_V5_DOWNGRADE: &str =
    "Checkpoint V5 sudah pernah tersegel; penyegelan berikutnya harus memakai V5 atau lebih baru";
const DETAIL_V6_DOWNGRADE: &str =
    "Checkpoint V6 sudah pernah tersegel; penyegelan berikutnya harus memakai V6";

/// V6 + MMR header columns persisted alongside V1..V5 hashes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CheckpointV6Header<'a> {
    pub snapshot_hash_v6: &'a Hash32,
    pub mmr_leaf_count: i64,
    pub mmr_root: &'a Hash32,
    pub mmr_peaks: &'a [u8],
}

/// Snapshot hashes of the layers a sealer binds; a layer the sealer does not know stays `None`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CheckpointHashes<'a> {
    pub v2: Option<&'a Hash32>,
    pub v3: Option<&'a Hash32>,
    pub v4: Option<&'a Hash32>,
    pub v5: Option<&'a Hash32>,
    pub v6: Option<CheckpointV6Header<'a>>,
}

fn header_layer_exists(
    tx: &mut Transaction<'_>,
    sql: &str,
    tenant_bytes: &[u8],
    projector_name: &str,
) -> Result<bool, ProjectorError> {
    tx.query_one(sql, &[&tenant_bytes, &projector_name])
        .map_err(|e| map_pg_error(&e))?
        .try_get(0)
        .map_err(|_| ProjectorError::InvalidDatabaseValue)
}

/// Refuses a seal older than the newest layer the tenant already holds (no silent downgrade).
/// A V5 header always carries a V4 hash, so the V4 check also covers V1-V3 sealers.
fn reject_downgrade(
    tx: &mut Transaction<'_>,
    tenant_bytes: &[u8],
    projector_name: &str,
    hashes: &CheckpointHashes<'_>,
) -> Result<(), ProjectorError> {
    if hashes.v6.is_some() {
        return Ok(());
    }
    let (sql, detail) = if hashes.v5.is_some() {
        (SQL_HAS_V6_HEADER, DETAIL_V6_DOWNGRADE)
    } else if hashes.v4.is_some() {
        (SQL_HAS_V5_HEADER, DETAIL_V5_DOWNGRADE)
    } else {
        (SQL_HAS_V4_HEADER, DETAIL_V4_DOWNGRADE)
    };
    if header_layer_exists(tx, sql, tenant_bytes, projector_name)? {
        return Err(ProjectorError::CheckpointIntegrityViolation {
            detail: detail.to_owned(),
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
    let hash_v5: Option<&[u8]> = hashes.v5.map(|h| h.as_bytes().as_slice());
    let hash_v6: Option<&[u8]> = hashes.v6.map(|h| h.snapshot_hash_v6.as_bytes().as_slice());
    let mmr_leaf_count: Option<i64> = hashes.v6.map(|h| h.mmr_leaf_count);
    let mmr_root: Option<&[u8]> = hashes.v6.map(|h| h.mmr_root.as_bytes().as_slice());
    let mmr_peaks: Option<&[u8]> = hashes.v6.map(|h| h.mmr_peaks);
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
            &hash_v5,
            &hash_v6,
            &mmr_leaf_count,
            &mmr_root,
            &mmr_peaks,
        ],
    )
    .map_err(|e| map_pg_error(&e))?;
    Ok(())
}
