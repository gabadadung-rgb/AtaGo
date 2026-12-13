//! Independent fail-closed verifier for Checkpoint Epoch V6, MMR Peaks,
//! and `daily_account_rollups` vs `ledger_entries` reconciliation (ADR-0168 D1..D13).

use atago_core::checkpoint_12b1a::EpochCheckpointMasterRow;
use atago_core::checkpoint_12b3::{
    compute_checkpoint_snapshot_hash_v6, EpochCheckpointV6AppendDigests, EpochCheckpointV6State,
};
use atago_core::constants::HASH_LEN;
use atago_core::ids::Hash32;
use atago_core::mmr::{decode_mmr_peaks, MmrAccumulator};

use crate::error::AuditorError;

/// Sealed V6 epoch checkpoint loaded from PostgreSQL for independent verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEpochCheckpointV6 {
    pub projector_name: String,
    pub epoch_seq: u64,
    pub last_server_seq: i64,
    pub snapshot_hash_v5: [u8; HASH_LEN],
    pub snapshot_hash_v6: [u8; HASH_LEN],
    pub mmr_leaf_count: u64,
    pub mmr_root: [u8; HASH_LEN],
    pub mmr_peaks_bytes: Vec<u8>,
    pub rows: Vec<EpochCheckpointMasterRow>,
    pub append_digests: EpochCheckpointV6AppendDigests,
}

/// Cumulative debit, credit, and entry counts from `ledger_entries` vs `daily_account_rollups`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AuditLedgerRollupTotals {
    pub ledger_debit_minor: i128,
    pub ledger_credit_minor: i128,
    pub ledger_entry_count: i128,
    pub rollup_debit_minor: i128,
    pub rollup_credit_minor: i128,
    pub rollup_entry_count: i128,
}

/// Complete V6 + MMR + daily rollup audit snapshot loaded for one tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditCheckpointV6Input {
    pub checkpoints_v6: Vec<AuditEpochCheckpointV6>,
    pub ledger_events: Vec<(i64, [u8; HASH_LEN])>,
    pub rollup_totals: Option<AuditLedgerRollupTotals>,
}

fn v6_err(detail: String) -> AuditorError {
    AuditorError::EpochCheckpointViolation { detail }
}

fn verify_mmr_against_ledger(
    cp: &AuditEpochCheckpointV6,
    ledger_events: &[(i64, [u8; HASH_LEN])],
) -> Result<Vec<Hash32>, AuditorError> {
    if cp.last_server_seq < 0 {
        return Err(v6_err(format!(
            "checkpoint V6 {} epoch {} memiliki last_server_seq negatif ({})",
            cp.projector_name, cp.epoch_seq, cp.last_server_seq
        )));
    }
    let decoded_peaks = decode_mmr_peaks(cp.mmr_leaf_count, &cp.mmr_peaks_bytes).map_err(|_| {
        v6_err(format!(
            "checkpoint V6 {} epoch {} memuat mmr_peaks tidak valid untuk mmr_leaf_count={}",
            cp.projector_name, cp.epoch_seq, cp.mmr_leaf_count
        ))
    })?;

    let mut acc = MmrAccumulator::new();
    let mut prev_seq: Option<i64> = None;
    for &(seq, event_hash) in ledger_events {
        if seq <= 0 {
            return Err(v6_err(format!(
                "urutan ledger tidak valid pada verifikasi MMR (seq={seq})"
            )));
        }
        if let Some(prev) = prev_seq {
            if seq <= prev {
                return Err(v6_err(format!(
                    "urutan ledger tidak monotonik naik pada verifikasi MMR ({prev} -> {seq})"
                )));
            }
        }
        prev_seq = Some(seq);
        if seq > cp.last_server_seq {
            continue;
        }
        acc.push_leaf(&Hash32::from_bytes(event_hash))
            .map_err(|_| v6_err("gagal mengakumulasi daun MMR dari ledger".to_owned()))?;
    }

    if acc.leaf_count() != cp.mmr_leaf_count {
        return Err(v6_err(format!(
            "mmr_leaf_count checkpoint V6 {} epoch {} tidak cocok: tersimpan {}, terhitung {}",
            cp.projector_name,
            cp.epoch_seq,
            cp.mmr_leaf_count,
            acc.leaf_count()
        )));
    }
    if acc.peaks() != decoded_peaks.as_slice() {
        return Err(v6_err(format!(
            "mmr_peaks checkpoint V6 {} epoch {} tidak cocok dengan hasil hitung ulang ledger",
            cp.projector_name, cp.epoch_seq
        )));
    }
    let computed_root = acc
        .root()
        .map_err(|_| v6_err("gagal menghitung mmr_root dari ledger".to_owned()))?;
    if computed_root.as_bytes() != &cp.mmr_root {
        return Err(v6_err(format!(
            "mmr_root checkpoint V6 {} epoch {} tidak cocok dengan hasil hitung ulang ledger",
            cp.projector_name, cp.epoch_seq
        )));
    }
    Ok(decoded_peaks)
}

/// Independently verifies one V6 epoch checkpoint: MMR recomputation from `append_only_ledger`,
/// 7 mutable snapshot tables, 7 append-only table digests, and `snapshot_hash_v6`.
pub fn verify_epoch_checkpoint_v6(
    cp: &AuditEpochCheckpointV6,
    ledger_events: &[(i64, [u8; HASH_LEN])],
) -> Result<(), AuditorError> {
    let decoded_peaks = verify_mmr_against_ledger(cp, ledger_events)?;
    let computed_v6 = compute_checkpoint_snapshot_hash_v6(
        &Hash32::from_bytes(cp.snapshot_hash_v5),
        &EpochCheckpointV6State {
            rows: &cp.rows,
            append_digests: &cp.append_digests,
            mmr_leaf_count: cp.mmr_leaf_count,
            mmr_peaks: &decoded_peaks,
        },
    )
    .map_err(|_| {
        v6_err(format!(
            "baris mutable atau header checkpoint V6 {} epoch {} tidak valid",
            cp.projector_name, cp.epoch_seq
        ))
    })?;
    if computed_v6.as_bytes() != &cp.snapshot_hash_v6 {
        return Err(v6_err(format!(
            "snapshot_hash_v6 checkpoint {} epoch {} tidak cocok dengan hitung ulang auditor",
            cp.projector_name, cp.epoch_seq
        )));
    }
    Ok(())
}

/// Verifies exact accounting equality between `daily_account_rollups` and `ledger_entries`.
pub fn verify_daily_rollup_totals(totals: &AuditLedgerRollupTotals) -> Result<(), AuditorError> {
    if totals.ledger_debit_minor < 0
        || totals.ledger_credit_minor < 0
        || totals.ledger_entry_count < 0
        || totals.rollup_debit_minor < 0
        || totals.rollup_credit_minor < 0
        || totals.rollup_entry_count < 0
    {
        return Err(v6_err(
            "total negatif ditemukan pada rekonsiliasi daily_account_rollups".to_owned(),
        ));
    }
    if totals.rollup_debit_minor != totals.rollup_credit_minor {
        return Err(v6_err(format!(
            "daily_account_rollups tidak seimbang: debit={} credit={}",
            totals.rollup_debit_minor, totals.rollup_credit_minor
        )));
    }
    if totals.rollup_debit_minor != totals.ledger_debit_minor
        || totals.rollup_credit_minor != totals.ledger_credit_minor
        || totals.rollup_entry_count != totals.ledger_entry_count
    {
        return Err(v6_err(format!(
            "total daily_account_rollups tidak cocok dengan ledger_entries: rollup=({},{},{}) ledger=({},{},{})",
            totals.rollup_debit_minor,
            totals.rollup_credit_minor,
            totals.rollup_entry_count,
            totals.ledger_debit_minor,
            totals.ledger_credit_minor,
            totals.ledger_entry_count
        )));
    }
    Ok(())
}

/// Verifies all sealed V6 checkpoints and, when present, daily rollup reconciliation totals.
pub fn verify_all_checkpoints_v6(input: &AuditCheckpointV6Input) -> Result<(), AuditorError> {
    for cp in &input.checkpoints_v6 {
        verify_epoch_checkpoint_v6(cp, &input.ledger_events)?;
    }
    if let Some(ref totals) = input.rollup_totals {
        verify_daily_rollup_totals(totals)?;
    }
    Ok(())
}
