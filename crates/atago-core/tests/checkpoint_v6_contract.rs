//! Contract and adversarial tests for Checkpoint Epoch V6, append-only streaming digests,
//! canonical row encoders for all 14 Fase 12B-3 tables, and daily account rollups
//! (SPEC-12B3-009, SPEC-12B3-035, SPEC-12B3-036; ADR-0168).

use atago_core::checkpoint_12b1a::EpochCheckpointMasterRow;
use atago_core::checkpoint_12b2::V5_TABLE_CASHIER_SHIFTS;
use atago_core::checkpoint_12b3::{
    compute_checkpoint_snapshot_hash_v6, EpochCheckpointV6AppendDigests, EpochCheckpointV6State,
    CHECKPOINT_V6_APPEND_TABLES, CHECKPOINT_V6_SNAPSHOT_TABLES, V6_APPEND_AR_SETTLEMENTS,
    V6_APPEND_AR_SETTLEMENT_ALLOCATIONS, V6_APPEND_CONTAINER_MOVEMENTS,
    V6_APPEND_CUSTOMER_ADVANCE_MOVEMENTS, V6_APPEND_SALES_RETURN_LINES,
    V6_APPEND_SALE_STOCK_ALLOCATIONS, V6_APPEND_SUPPLIER_AP_SETTLEMENTS, V6_TABLE_AR_OPEN_INVOICES,
    V6_TABLE_CONTAINER_LOCATION_BALANCES, V6_TABLE_CUSTOMER_ADVANCE_BALANCES,
    V6_TABLE_CUSTOMER_CONTAINER_BALANCES, V6_TABLE_CUSTOMER_CREDIT_POLICIES,
    V6_TABLE_DAILY_ACCOUNT_ROLLUPS, V6_TABLE_SUPPLIER_CONTAINER_BALANCES,
};
use atago_core::checkpoint_12b3_append_rows::{
    ar_settlement_allocation_master_row, ar_settlement_master_row, container_movement_master_row,
    customer_advance_movement_master_row, sale_stock_allocation_master_row,
    sales_return_line_master_row, supplier_ap_settlement_master_row, ArSettlementAllocationRow,
    ArSettlementRow, ContainerMovementRow, CustomerAdvanceMovementRow, SaleStockAllocationRow,
    SalesReturnLineRow, SupplierApSettlementRow,
};
use atago_core::checkpoint_12b3_digest::{compute_append_table_digest, AppendOnlyTableHasher};
use atago_core::checkpoint_12b3_rows::{
    ar_open_invoice_master_row, container_location_balance_master_row,
    customer_advance_balance_master_row, customer_container_balance_master_row,
    customer_credit_policy_master_row, daily_account_rollup_master_row,
    supplier_container_balance_master_row, ArOpenInvoiceRow, ContainerLocationBalanceRow,
    CustomerAdvanceBalanceRow, CustomerContainerBalanceRow, CustomerCreditPolicyRow,
    DailyAccountRollupRow, SupplierContainerBalanceRow,
};
use atago_core::constants::{LEGACY_UNSCOPED_LOCATION_ID, UUID_LEN};
use atago_core::daily_rollup::{
    resolve_rollup_location, utc_business_date_from_micros, DailyRollupAccumulator,
    RollupLocationScope,
};
use atago_core::error::DomainError;
use atago_core::ids::Hash32;
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::mmr::MmrAccumulator;

fn id(tag: u8) -> [u8; UUID_LEN] {
    [tag; UUID_LEN]
}

fn base_v5(tag: u8) -> Hash32 {
    Hash32::from_bytes([tag; 32])
}

fn sample_snapshot_rows() -> Result<Vec<EpochCheckpointMasterRow>, DomainError> {
    Ok(vec![
        customer_credit_policy_master_row(&CustomerCreditPolicyRow {
            customer_id: id(1),
            price_tier_code: "GROSIR",
            credit_limit_minor: 5_000_000,
            warning_threshold_bps: 8_000,
            max_container_loan_scaled: 20_0000,
            credit_status: "ACTIVE",
            win_occurred_at_us: 1_700_000_000_000_000,
            win_actor_id: id(2),
            win_event_id: id(3),
        })?,
        customer_advance_balance_master_row(&CustomerAdvanceBalanceRow {
            customer_id: id(1),
            balance_minor: -25_000,
            needs_review: true,
            last_event_id: id(4),
        })?,
        ar_open_invoice_master_row(&ArOpenInvoiceRow {
            sale_event_id: id(5),
            customer_id: id(1),
            location_id: id(6),
            occurred_at_us: 1_700_000_000_000_000,
            original_minor: 100_000,
            remaining_minor: 40_000,
            status: "PARTIAL",
            needs_review: false,
            last_event_id: id(7),
        })?,
        container_location_balance_master_row(&ContainerLocationBalanceRow {
            location_id: id(6),
            container_item_id: id(8),
            full_qty: "12.0000",
            empty_qty: "-1.0000",
            needs_review: true,
            last_event_id: id(9),
        })?,
        customer_container_balance_master_row(&CustomerContainerBalanceRow {
            customer_id: id(1),
            container_item_id: id(8),
            loaned_qty: "2.0000",
            deposit_qty: "1.0000",
            deposit_minor: -50_000,
            needs_review: true,
            last_event_id: id(10),
        })?,
        supplier_container_balance_master_row(&SupplierContainerBalanceRow {
            supplier_id: id(11),
            container_item_id: id(8),
            sent_empty_qty: "5.0000",
            received_full_qty: "5.0000",
            needs_review: false,
            last_event_id: id(12),
        })?,
        daily_account_rollup_master_row(&DailyAccountRollupRow {
            location_id: id(6),
            business_date_utc: "2026-12-13",
            account_code: "CASH_DRAWER",
            debit_minor: 150_000,
            credit_minor: 50_000,
            entry_count: 3,
        })?,
    ])
}

fn sample_append_digests() -> Result<EpochCheckpointV6AppendDigests, DomainError> {
    let sale_alloc = sale_stock_allocation_master_row(&SaleStockAllocationRow {
        sale_event_id: id(20),
        line_no: 0,
        item_id: id(21),
        location_id: id(6),
        batch_code: "B01",
        expiry_date: "2027-06-30",
        qty: "2.5000",
        cost_minor: 35_000,
        costed: true,
        needs_review: false,
    })?;
    let ret_line = sales_return_line_master_row(&SalesReturnLineRow {
        return_event_id: id(22),
        return_line_no: 0,
        original_sale_event_id: id(20),
        item_id: id(21),
        location_id: id(6),
        base_qty_scaled: "1.0000",
        refund_minor: 20_000,
        restock: true,
        needs_review: false,
    })?;
    let adv_mov = customer_advance_movement_master_row(&CustomerAdvanceMovementRow {
        event_id: id(23),
        event_type: "customer_deposit_in",
        customer_id: id(1),
        location_id: id(6),
        delta_minor: -10_000,
        method_code: "CASH",
        note: "potong kasbon",
        occurred_at_us: 1_700_000_001_000_000,
    })?;
    let ap_settle = supplier_ap_settlement_master_row(&SupplierApSettlementRow {
        event_id: id(24),
        event_type: "ap_settlement",
        ref_id: id(25),
        supplier_id: id(11),
        location_id: id(6),
        liability_type: "AP_SUPPLIER",
        amount_minor: 500_000,
        counter_account: "CASH_VAULT",
        reason_code: "",
        external_ref: "INV-001",
        note: "",
        occurred_at_us: 1_700_000_002_000_000,
    })?;
    let ar_settle = ar_settlement_master_row(&ArSettlementRow {
        event_id: id(26),
        event_type: "debt_settlement",
        customer_id: id(1),
        location_id: id(6),
        allocation_mode: "FIFO_OLDEST_FIRST",
        method_code: "CASH",
        reason_code: "",
        allow_advance_credit: false,
        paid_minor: 60_000,
        ar_minor: 60_000,
        advance_minor: 0,
        applied_minor: 60_000,
        unapplied_minor: 0,
        needs_review: false,
        note: "",
        occurred_at_us: 1_700_000_003_000_000,
    })?;
    let ar_alloc = ar_settlement_allocation_master_row(&ArSettlementAllocationRow {
        settlement_event_id: id(26),
        alloc_seq: 0,
        sale_event_id: id(5),
        customer_id: id(1),
        allocated_minor: 60_000,
        remaining_after_minor: 40_000,
        occurred_at_us: 1_700_000_003_000_000,
    })?;
    let cont_mov = container_movement_master_row(&ContainerMovementRow {
        event_id: id(27),
        line_no: 0,
        event_type: "sale",
        location_id: id(6),
        customer_id: None,
        supplier_id: None,
        container_item_id: id(8),
        full_delta: "-1.0000",
        empty_delta: "1.0000",
        loan_delta: "0.0000",
        deposit_qty_delta: "0.0000",
        deposit_minor_delta: 0,
        sent_empty_delta: "0.0000",
        received_full_delta: "0.0000",
        line_cost_minor: 0,
        needs_review: false,
        occurred_at_us: 1_700_000_004_000_000,
    })?;

    Ok(EpochCheckpointV6AppendDigests {
        sale_stock_allocations: compute_append_table_digest(
            V6_APPEND_SALE_STOCK_ALLOCATIONS,
            &[sale_alloc],
        )?,
        sales_return_lines: compute_append_table_digest(V6_APPEND_SALES_RETURN_LINES, &[ret_line])?,
        customer_advance_movements: compute_append_table_digest(
            V6_APPEND_CUSTOMER_ADVANCE_MOVEMENTS,
            &[adv_mov],
        )?,
        supplier_ap_settlements: compute_append_table_digest(
            V6_APPEND_SUPPLIER_AP_SETTLEMENTS,
            &[ap_settle],
        )?,
        ar_settlements: compute_append_table_digest(V6_APPEND_AR_SETTLEMENTS, &[ar_settle])?,
        ar_settlement_allocations: compute_append_table_digest(
            V6_APPEND_AR_SETTLEMENT_ALLOCATIONS,
            &[ar_alloc],
        )?,
        container_movements: compute_append_table_digest(
            V6_APPEND_CONTAINER_MOVEMENTS,
            &[cont_mov],
        )?,
    })
}

#[test]
fn v6_table_lists_cover_all_14_tables_disjointly() {
    assert_eq!(CHECKPOINT_V6_SNAPSHOT_TABLES.len(), 7);
    assert_eq!(CHECKPOINT_V6_APPEND_TABLES.len(), 7);
    for snap in CHECKPOINT_V6_SNAPSHOT_TABLES {
        assert!(!CHECKPOINT_V6_APPEND_TABLES.contains(&snap));
    }
}

#[test]
fn v6_hash_is_order_independent_and_sensitive_to_every_layer() -> Result<(), DomainError> {
    let rows = sample_snapshot_rows()?;
    let mut reversed_rows = rows.clone();
    reversed_rows.reverse();
    let digests = sample_append_digests()?;
    let mut mmr = MmrAccumulator::new();
    mmr.push_leaf(&Hash32::from_bytes([0x11; 32]))?;
    mmr.push_leaf(&Hash32::from_bytes([0x22; 32]))?;
    mmr.push_leaf(&Hash32::from_bytes([0x33; 32]))?;

    let state_a = EpochCheckpointV6State {
        rows: &rows,
        append_digests: &digests,
        mmr_leaf_count: mmr.leaf_count(),
        mmr_peaks: mmr.peaks(),
    };
    let state_b = EpochCheckpointV6State {
        rows: &reversed_rows,
        append_digests: &digests,
        mmr_leaf_count: mmr.leaf_count(),
        mmr_peaks: mmr.peaks(),
    };
    let hash_a = compute_checkpoint_snapshot_hash_v6(&base_v5(1), &state_a)?;
    let hash_b = compute_checkpoint_snapshot_hash_v6(&base_v5(1), &state_b)?;
    assert_eq!(hash_a, hash_b);

    // Changing base_v5 changes hash.
    assert_ne!(
        hash_a,
        compute_checkpoint_snapshot_hash_v6(&base_v5(2), &state_a)?
    );

    // Changing MMR peaks changes hash.
    let empty_mmr_state = EpochCheckpointV6State {
        rows: &rows,
        append_digests: &digests,
        mmr_leaf_count: 0,
        mmr_peaks: &[],
    };
    assert_ne!(
        hash_a,
        compute_checkpoint_snapshot_hash_v6(&base_v5(1), &empty_mmr_state)?
    );

    // Changing any append-only digest changes hash.
    let mut altered_digests = digests;
    altered_digests.sale_stock_allocations.row_count = 2;
    let altered_state = EpochCheckpointV6State {
        rows: &rows,
        append_digests: &altered_digests,
        mmr_leaf_count: mmr.leaf_count(),
        mmr_peaks: mmr.peaks(),
    };
    assert_ne!(
        hash_a,
        compute_checkpoint_snapshot_hash_v6(&base_v5(1), &altered_state)?
    );

    // Dropping any single snapshot row changes hash.
    let fewer_rows = rows.get(..6).ok_or(DomainError::MalformedCbor)?;
    let fewer_state = EpochCheckpointV6State {
        rows: fewer_rows,
        append_digests: &digests,
        mmr_leaf_count: mmr.leaf_count(),
        mmr_peaks: mmr.peaks(),
    };
    assert_ne!(
        hash_a,
        compute_checkpoint_snapshot_hash_v6(&base_v5(1), &fewer_state)?
    );

    Ok(())
}

#[test]
fn v6_hash_rejects_unknown_tables_duplicates_and_bad_mmr_peaks() -> Result<(), DomainError> {
    let empty_digests = EpochCheckpointV6AppendDigests::empty()?;

    // V5 table or append-only table inside V6 snapshot rows must fail.
    for bad_table in [
        V5_TABLE_CASHIER_SHIFTS,
        V6_APPEND_SALE_STOCK_ALLOCATIONS,
        "unknown_table",
    ] {
        let bad_row = EpochCheckpointMasterRow {
            table_name: bad_table.to_owned(),
            key: vec![1],
            canonical_row: vec![0xa0],
        };
        let state = EpochCheckpointV6State {
            rows: &[bad_row],
            append_digests: &empty_digests,
            mmr_leaf_count: 0,
            mmr_peaks: &[],
        };
        assert!(compute_checkpoint_snapshot_hash_v6(&base_v5(1), &state).is_err());
    }

    // Duplicate (table_name, key) fails with DuplicateMapKey.
    let dup = EpochCheckpointMasterRow {
        table_name: V6_TABLE_AR_OPEN_INVOICES.to_owned(),
        key: vec![1, 2],
        canonical_row: vec![0xa0],
    };
    let dup_rows = [dup.clone(), dup];
    let dup_state = EpochCheckpointV6State {
        rows: &dup_rows,
        append_digests: &empty_digests,
        mmr_leaf_count: 0,
        mmr_peaks: &[],
    };
    assert_eq!(
        compute_checkpoint_snapshot_hash_v6(&base_v5(1), &dup_state),
        Err(DomainError::DuplicateMapKey)
    );

    // Mismatched MMR peak count fails.
    let bad_mmr = EpochCheckpointV6State {
        rows: &[],
        append_digests: &empty_digests,
        mmr_leaf_count: 3, // requires 2 peaks
        mmr_peaks: &[Hash32::from_bytes([1; 32])],
    };
    assert!(compute_checkpoint_snapshot_hash_v6(&base_v5(1), &bad_mmr).is_err());

    Ok(())
}

#[test]
fn append_only_streaming_hasher_enforces_strict_order_and_table_domain() -> Result<(), DomainError>
{
    // Empty digests across different append-only tables are domain-separated.
    let d1 = AppendOnlyTableHasher::new(V6_APPEND_SALE_STOCK_ALLOCATIONS)?.finish();
    let d2 = AppendOnlyTableHasher::new(V6_APPEND_SALES_RETURN_LINES)?.finish();
    assert_eq!(d1.row_count, 0);
    assert_eq!(d2.row_count, 0);
    assert_ne!(d1.digest, d2.digest);

    // Unknown or snapshot table name rejected.
    assert!(AppendOnlyTableHasher::new(V6_TABLE_DAILY_ACCOUNT_ROLLUPS).is_err());
    assert!(AppendOnlyTableHasher::new("bogus").is_err());

    // Strict ascending key order matches order-independent helper.
    let row_a = EpochCheckpointMasterRow {
        table_name: V6_APPEND_AR_SETTLEMENTS.to_owned(),
        key: vec![0x01, 0x00],
        canonical_row: vec![0xa0],
    };
    let row_b = EpochCheckpointMasterRow {
        table_name: V6_APPEND_AR_SETTLEMENTS.to_owned(),
        key: vec![0x01, 0x01],
        canonical_row: vec![0xa0],
    };
    let mut streamed = AppendOnlyTableHasher::new(V6_APPEND_AR_SETTLEMENTS)?;
    streamed.push_row(&row_a)?;
    streamed.push_row(&row_b)?;
    let streamed_digest = streamed.finish();
    let unordered_digest =
        compute_append_table_digest(V6_APPEND_AR_SETTLEMENTS, &[row_b.clone(), row_a.clone()])?;
    assert_eq!(streamed_digest, unordered_digest);
    assert_eq!(streamed_digest.row_count, 2);

    // Out-of-order key rejected.
    let mut bad_order = AppendOnlyTableHasher::new(V6_APPEND_AR_SETTLEMENTS)?;
    bad_order.push_row(&row_b)?;
    assert!(bad_order.push_row(&row_a).is_err());

    // Duplicate key rejected with DuplicateMapKey.
    let mut bad_dup = AppendOnlyTableHasher::new(V6_APPEND_AR_SETTLEMENTS)?;
    bad_dup.push_row(&row_a)?;
    assert_eq!(bad_dup.push_row(&row_a), Err(DomainError::DuplicateMapKey));

    // Wrong table row rejected.
    let wrong_table_row = EpochCheckpointMasterRow {
        table_name: V6_APPEND_CONTAINER_MOVEMENTS.to_owned(),
        key: vec![0x02],
        canonical_row: vec![0xa0],
    };
    let mut wrong = AppendOnlyTableHasher::new(V6_APPEND_AR_SETTLEMENTS)?;
    assert!(wrong.push_row(&wrong_table_row).is_err());

    Ok(())
}

#[test]
fn row_encoders_reject_invalid_decimals_and_dates() {
    assert!(daily_account_rollup_master_row(&DailyAccountRollupRow {
        location_id: id(1),
        business_date_utc: "2026-13-01",
        account_code: "CASH_DRAWER",
        debit_minor: 100,
        credit_minor: 0,
        entry_count: 1,
    })
    .is_err());

    assert!(daily_account_rollup_master_row(&DailyAccountRollupRow {
        location_id: id(1),
        business_date_utc: "2026-12-13",
        account_code: "   ",
        debit_minor: 100,
        credit_minor: 0,
        entry_count: 1,
    })
    .is_err());

    assert!(
        container_location_balance_master_row(&ContainerLocationBalanceRow {
            location_id: id(1),
            container_item_id: id(2),
            full_qty: "-0.0000",
            empty_qty: "0.0000",
            needs_review: false,
            last_event_id: id(3),
        })
        .is_err()
    );

    assert!(sale_stock_allocation_master_row(&SaleStockAllocationRow {
        sale_event_id: id(1),
        line_no: 0,
        item_id: id(2),
        location_id: id(3),
        batch_code: "",
        expiry_date: "not-a-date",
        qty: "1.0000",
        cost_minor: 0,
        costed: false,
        needs_review: false,
    })
    .is_err());
}

#[test]
fn daily_rollup_date_conversion_scope_policy_and_overflow_safety() -> Result<(), DomainError> {
    // Epoch, leap years, non-leap 2100, and UTC midnight boundary.
    assert_eq!(utc_business_date_from_micros(0)?, "1970-01-01");
    assert_eq!(
        utc_business_date_from_micros(951_782_400_000_000)?,
        "2000-02-29"
    );
    assert_eq!(
        utc_business_date_from_micros(1_709_164_800_000_000)?,
        "2024-02-29"
    );
    assert_eq!(
        utc_business_date_from_micros(1_797_206_399_999_999)?,
        "2026-12-13"
    );
    assert_eq!(
        utc_business_date_from_micros(1_797_206_400_000_000)?,
        "2026-12-14"
    );
    assert!(utc_business_date_from_micros(-1).is_err());

    // D7-B1: strict branch rejects nil UUID, accepts non-nil; legacy unscoped resolves to nil.
    assert!(resolve_rollup_location(RollupLocationScope::StrictBranch(
        LEGACY_UNSCOPED_LOCATION_ID
    ))
    .is_err());
    assert_eq!(
        resolve_rollup_location(RollupLocationScope::StrictBranch(id(7)))?,
        id(7)
    );
    assert_eq!(
        resolve_rollup_location(RollupLocationScope::LegacyUnscoped)?,
        LEGACY_UNSCOPED_LOCATION_ID
    );

    // Pure accumulation & balance verification.
    let mut acc = DailyRollupAccumulator::new();
    let entries = vec![
        JournalRow {
            entry_id: id(50),
            account_code: "CASH_DRAWER".to_owned(),
            side: JournalSide::Debit,
            amount_minor: 75_000,
        },
        JournalRow {
            entry_id: id(51),
            account_code: "SALES".to_owned(),
            side: JournalSide::Credit,
            amount_minor: 75_000,
        },
    ];
    acc.apply_journal_rows(
        RollupLocationScope::StrictBranch(id(7)),
        1_797_206_399_999_999,
        &entries,
    )?;
    acc.apply_journal_rows(
        RollupLocationScope::LegacyUnscoped,
        1_797_206_400_000_000,
        &entries,
    )?;
    acc.verify_balanced()?;

    let master_rows = acc.to_master_rows()?;
    assert_eq!(master_rows.len(), 4);
    for row in &master_rows {
        assert_eq!(row.table_name, V6_TABLE_DAILY_ACCOUNT_ROLLUPS);
    }

    // Overflow must fail atomically without corrupting existing state.
    let before = acc.to_master_rows()?;
    let overflow_entries = vec![
        JournalRow {
            entry_id: id(52),
            account_code: "CASH_DRAWER".to_owned(),
            side: JournalSide::Debit,
            amount_minor: i64::MAX,
        },
        JournalRow {
            entry_id: id(53),
            account_code: "SALES".to_owned(),
            side: JournalSide::Credit,
            amount_minor: i64::MAX,
        },
    ];
    assert!(acc
        .apply_journal_rows(
            RollupLocationScope::StrictBranch(id(7)),
            1_797_206_399_999_999,
            &overflow_entries,
        )
        .is_err());
    assert_eq!(acc.to_master_rows()?, before);

    // Non-positive amount or blank account_code must fail.
    let bad_entry = vec![JournalRow {
        entry_id: id(54),
        account_code: "CASH_DRAWER".to_owned(),
        side: JournalSide::Debit,
        amount_minor: 0,
    }];
    assert!(acc
        .apply_journal_rows(RollupLocationScope::StrictBranch(id(7)), 0, &bad_entry)
        .is_err());

    Ok(())
}

#[test]
fn snapshot_table_constants_match_exact_sql_names() {
    assert_eq!(
        CHECKPOINT_V6_SNAPSHOT_TABLES,
        [
            V6_TABLE_CUSTOMER_CREDIT_POLICIES,
            V6_TABLE_CUSTOMER_ADVANCE_BALANCES,
            V6_TABLE_AR_OPEN_INVOICES,
            V6_TABLE_CONTAINER_LOCATION_BALANCES,
            V6_TABLE_CUSTOMER_CONTAINER_BALANCES,
            V6_TABLE_SUPPLIER_CONTAINER_BALANCES,
            V6_TABLE_DAILY_ACCOUNT_ROLLUPS,
        ]
    );
}
