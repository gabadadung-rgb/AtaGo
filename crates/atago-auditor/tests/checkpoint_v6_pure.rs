//! Pure fail-closed unit/integration tests for Checkpoint Epoch V6, MMR Peaks,
//! and `daily_account_rollups` vs `ledger_entries` verification in `atago-auditor` (ADR-0168).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::fallible_impl_from
)]

use atago_auditor::checkpoint_v6_verify::{
    verify_all_checkpoints_v6, verify_daily_rollup_totals, verify_epoch_checkpoint_v6,
    AuditCheckpointV6Input, AuditEpochCheckpointV6, AuditLedgerRollupTotals,
};
use atago_auditor::error::AuditorError;
use atago_core::checkpoint_12b3::{
    compute_checkpoint_snapshot_hash_v6, EpochCheckpointV6AppendDigests, EpochCheckpointV6State,
    V6_APPEND_SALE_STOCK_ALLOCATIONS,
};
use atago_core::checkpoint_12b3_append_rows::{
    sale_stock_allocation_master_row, SaleStockAllocationRow,
};
use atago_core::checkpoint_12b3_digest::compute_append_table_digest;
use atago_core::checkpoint_12b3_rows::{daily_account_rollup_master_row, DailyAccountRollupRow};
use atago_core::constants::{HASH_LEN, UUID_LEN};
use atago_core::ids::Hash32;
use atago_core::mmr::{encode_mmr_peaks, MmrAccumulator};

fn sample_hash(tag: u8) -> [u8; HASH_LEN] {
    let mut out = [0u8; HASH_LEN];
    for (idx, b) in out.iter_mut().enumerate() {
        *b = tag.wrapping_add(idx as u8);
    }
    out
}

fn sample_uuid(tag: u8) -> [u8; UUID_LEN] {
    let mut out = [0u8; UUID_LEN];
    for (idx, b) in out.iter_mut().enumerate() {
        *b = tag.wrapping_add(idx as u8);
    }
    out
}

type LedgerEvents = Vec<(i64, [u8; HASH_LEN])>;
type V6Fixture = (AuditEpochCheckpointV6, LedgerEvents);

fn build_valid_v6_fixture() -> Result<V6Fixture, String> {
    let ledger_events = vec![
        (1, sample_hash(0x11)),
        (2, sample_hash(0x22)),
        (3, sample_hash(0x33)),
        (4, sample_hash(0x44)),
    ];
    let last_server_seq = 3i64;

    let mut acc = MmrAccumulator::new();
    for &(seq, ev_hash) in &ledger_events {
        if seq <= last_server_seq {
            acc.push_leaf(&Hash32::from_bytes(ev_hash))
                .map_err(|e| format!("{e:?}"))?;
        }
    }
    let mmr_root = *acc.root().map_err(|e| format!("{e:?}"))?.as_bytes();
    let mmr_peaks_bytes =
        encode_mmr_peaks(acc.leaf_count(), acc.peaks()).map_err(|e| format!("{e:?}"))?;

    let rows = vec![daily_account_rollup_master_row(&DailyAccountRollupRow {
        location_id: sample_uuid(0xA1),
        business_date_utc: "2026-12-13",
        account_code: "1101",
        debit_minor: 50_000,
        credit_minor: 0,
        entry_count: 1,
    })
    .map_err(|e| format!("{e:?}"))?];

    let mut append_digests =
        EpochCheckpointV6AppendDigests::empty().map_err(|e| format!("{e:?}"))?;
    let alloc_row = sale_stock_allocation_master_row(&SaleStockAllocationRow {
        sale_event_id: sample_uuid(0xB1),
        line_no: 0,
        item_id: sample_uuid(0xB2),
        location_id: sample_uuid(0xA1),
        batch_code: "BATCH-01",
        expiry_date: "2027-06-30",
        qty: "2.0000",
        cost_minor: 30_000,
        costed: true,
        needs_review: false,
    })
    .map_err(|e| format!("{e:?}"))?;
    append_digests.sale_stock_allocations =
        compute_append_table_digest(V6_APPEND_SALE_STOCK_ALLOCATIONS, &[alloc_row])
            .map_err(|e| format!("{e:?}"))?;

    let snapshot_hash_v5 = sample_hash(0x55);
    let snapshot_hash_v6 = *compute_checkpoint_snapshot_hash_v6(
        &Hash32::from_bytes(snapshot_hash_v5),
        &EpochCheckpointV6State {
            rows: &rows,
            append_digests: &append_digests,
            mmr_leaf_count: acc.leaf_count(),
            mmr_peaks: acc.peaks(),
        },
    )
    .map_err(|e| format!("{e:?}"))?
    .as_bytes();

    let cp = AuditEpochCheckpointV6 {
        projector_name: "pos_m1_v6".to_owned(),
        epoch_seq: 1,
        last_server_seq,
        snapshot_hash_v5,
        snapshot_hash_v6,
        mmr_leaf_count: acc.leaf_count(),
        mmr_root,
        mmr_peaks_bytes,
        rows,
        append_digests,
    };
    Ok((cp, ledger_events))
}

#[test]
fn valid_v6_checkpoint_and_empty_tenant_pass() -> Result<(), String> {
    let (cp, ledger_events) = build_valid_v6_fixture()?;
    let input = AuditCheckpointV6Input {
        checkpoints_v6: vec![cp],
        ledger_events,
        rollup_totals: Some(AuditLedgerRollupTotals {
            ledger_debit_minor: 50_000,
            ledger_credit_minor: 50_000,
            ledger_entry_count: 2,
            rollup_debit_minor: 50_000,
            rollup_credit_minor: 50_000,
            rollup_entry_count: 2,
        }),
    };
    verify_all_checkpoints_v6(&input).map_err(|e| e.to_string())?;

    // Empty tenant case (mmr_leaf_count = 0, mmr_peaks = [])
    let empty_acc = MmrAccumulator::new();
    let empty_root = *empty_acc.root().map_err(|e| format!("{e:?}"))?.as_bytes();
    let append_digests = EpochCheckpointV6AppendDigests::empty().map_err(|e| format!("{e:?}"))?;
    let v5 = sample_hash(0x77);
    let v6 = *compute_checkpoint_snapshot_hash_v6(
        &Hash32::from_bytes(v5),
        &EpochCheckpointV6State {
            rows: &[],
            append_digests: &append_digests,
            mmr_leaf_count: 0,
            mmr_peaks: &[],
        },
    )
    .map_err(|e| format!("{e:?}"))?
    .as_bytes();
    let empty_cp = AuditEpochCheckpointV6 {
        projector_name: "pos_m1_empty".to_owned(),
        epoch_seq: 1,
        last_server_seq: 0,
        snapshot_hash_v5: v5,
        snapshot_hash_v6: v6,
        mmr_leaf_count: 0,
        mmr_root: empty_root,
        mmr_peaks_bytes: Vec::new(),
        rows: Vec::new(),
        append_digests,
    };
    verify_epoch_checkpoint_v6(&empty_cp, &[]).map_err(|e| e.to_string())?;
    Ok(())
}

#[test]
fn tampered_v6_hash_v5_base_mmr_mutable_or_append_digests_fail_closed() -> Result<(), String> {
    let (base_cp, ledger_events) = build_valid_v6_fixture()?;

    // 1. Tamper snapshot_hash_v6
    let mut bad_v6 = base_cp.clone();
    bad_v6.snapshot_hash_v6[0] ^= 0x01;
    assert!(matches!(
        verify_epoch_checkpoint_v6(&bad_v6, &ledger_events),
        Err(AuditorError::EpochCheckpointViolation { .. })
    ));

    // 2. Tamper snapshot_hash_v5
    let mut bad_v5 = base_cp.clone();
    bad_v5.snapshot_hash_v5[0] ^= 0x01;
    assert!(matches!(
        verify_epoch_checkpoint_v6(&bad_v5, &ledger_events),
        Err(AuditorError::EpochCheckpointViolation { .. })
    ));

    // 3. Tamper mmr_root
    let mut bad_root = base_cp.clone();
    bad_root.mmr_root[0] ^= 0x80;
    assert!(matches!(
        verify_epoch_checkpoint_v6(&bad_root, &ledger_events),
        Err(AuditorError::EpochCheckpointViolation { .. })
    ));

    // 4. Tamper mmr_peaks_bytes
    let mut bad_peaks = base_cp.clone();
    if let Some(first) = bad_peaks.mmr_peaks_bytes.first_mut() {
        *first ^= 0x01;
    }
    assert!(matches!(
        verify_epoch_checkpoint_v6(&bad_peaks, &ledger_events),
        Err(AuditorError::EpochCheckpointViolation { .. })
    ));

    // 5. Tamper mmr_leaf_count
    let mut bad_count = base_cp.clone();
    bad_count.mmr_leaf_count = 2;
    assert!(matches!(
        verify_epoch_checkpoint_v6(&bad_count, &ledger_events),
        Err(AuditorError::EpochCheckpointViolation { .. })
    ));

    // 6. Tamper mutable row
    let mut bad_rows = base_cp.clone();
    bad_rows.rows.clear();
    assert!(matches!(
        verify_epoch_checkpoint_v6(&bad_rows, &ledger_events),
        Err(AuditorError::EpochCheckpointViolation { .. })
    ));

    // 7. Tamper append-only digest
    let mut bad_append = base_cp.clone();
    bad_append.append_digests =
        EpochCheckpointV6AppendDigests::empty().map_err(|e| format!("{e:?}"))?;
    assert!(matches!(
        verify_epoch_checkpoint_v6(&bad_append, &ledger_events),
        Err(AuditorError::EpochCheckpointViolation { .. })
    ));

    // 8. Non-monotonic ledger sequence
    let bad_ledger = vec![(2, sample_hash(0x22)), (1, sample_hash(0x11))];
    assert!(matches!(
        verify_epoch_checkpoint_v6(&base_cp, &bad_ledger),
        Err(AuditorError::EpochCheckpointViolation { .. })
    ));
    Ok(())
}

#[test]
fn daily_rollup_reconciliation_rejects_mismatch_imbalance_and_negatives() {
    let mismatch_amount = AuditLedgerRollupTotals {
        ledger_debit_minor: 50_000,
        ledger_credit_minor: 50_000,
        ledger_entry_count: 2,
        rollup_debit_minor: 49_999,
        rollup_credit_minor: 49_999,
        rollup_entry_count: 2,
    };
    assert!(matches!(
        verify_daily_rollup_totals(&mismatch_amount),
        Err(AuditorError::EpochCheckpointViolation { .. })
    ));

    let unbalanced = AuditLedgerRollupTotals {
        ledger_debit_minor: 50_000,
        ledger_credit_minor: 50_000,
        ledger_entry_count: 2,
        rollup_debit_minor: 50_000,
        rollup_credit_minor: 40_000,
        rollup_entry_count: 2,
    };
    assert!(matches!(
        verify_daily_rollup_totals(&unbalanced),
        Err(AuditorError::EpochCheckpointViolation { .. })
    ));

    let mismatch_count = AuditLedgerRollupTotals {
        ledger_debit_minor: 50_000,
        ledger_credit_minor: 50_000,
        ledger_entry_count: 2,
        rollup_debit_minor: 50_000,
        rollup_credit_minor: 50_000,
        rollup_entry_count: 3,
    };
    assert!(matches!(
        verify_daily_rollup_totals(&mismatch_count),
        Err(AuditorError::EpochCheckpointViolation { .. })
    ));

    let negative = AuditLedgerRollupTotals {
        ledger_debit_minor: -1,
        ledger_credit_minor: -1,
        ledger_entry_count: 0,
        rollup_debit_minor: -1,
        rollup_credit_minor: -1,
        rollup_entry_count: 0,
    };
    assert!(matches!(
        verify_daily_rollup_totals(&negative),
        Err(AuditorError::EpochCheckpointViolation { .. })
    ));
}
