//! Tests for POS M-1 local projection cache rebuild and HLC server_now_micros advance (ADR-0121 Irisan E).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::collections::BTreeSet;

use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{GENESIS_DEVICE_HEAD, MICROS_PER_SEC, QUARANTINE_TTL_MICROS, UUID_LEN};
use atago_core::device_head::next_device_head;
use atago_core::epoch_checkpoint::{
    compute_checkpoint_snapshot_hash, EpochCheckpointItem, EpochCheckpointSale,
    EpochCheckpointSaleState, EpochSnapshotHeader,
};
use atago_core::ids::{EventId, Hash32, ItemId};
use atago_core::pos_m1::{
    encode_sale_body, encode_sale_payload, encode_sale_reversal_body, SaleItemLine, SaleJournalIds,
    SaleReversalSpec, SaleSpec, EVENT_TYPE_SALE, EVENT_TYPE_SALE_REVERSAL, POS_M1_SCHEMA_VERSION,
    QTY_SCALE,
};
use atago_core::preimage::device_preimage;
use atago_core::signer::DeviceSignerPort;
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::projection::{
    CatalogCacheEpochCheckpoint, CatalogCacheSnapshotItem, ServerTailEvent,
};
use atago_vault_sql::record::{SignedRecordInput, StepUpApproval};
use atago_vault_sql::recovery::{DeviceHorizon, SyncEventStatus, SyncStatusEntry, SyncStatusReply};
use common::{
    actor_signer, approver_signer, device_signer, fixture, mldsa_signer, t, test_actor_id, TempDb,
    TestEntropy, OCCURRED_AT_MICROS,
};

fn cert_window() -> CertValidityWindow {
    CertValidityWindow::new(
        0,
        OCCURRED_AT_MICROS + 10 * 365 * 24 * 3600 * i64::try_from(MICROS_PER_SEC).unwrap(),
    )
    .unwrap()
}

fn item_complete() -> ItemId {
    ItemId::from_bytes([0x11; UUID_LEN])
}

fn item_incomplete() -> ItemId {
    ItemId::from_bytes([0x22; UUID_LEN])
}

#[test]
fn reconcile_advances_local_hlc_with_server_now_micros_and_rebuilds_cache() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("pos_m1_cache");
    let dev = device_signer();
    let mut entropy = TestEntropy(7);

    let mut gdb = GuardedDb::open(
        &tmp.0,
        &mut session,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    let cert_win = cert_window();

    // Event 1: valid sale of 1.5000 units of item_complete (will be ACKED)
    let e1 = EventId::from_bytes([0xe1; UUID_LEN]);
    let spec1 = SaleSpec {
        actor_id: test_actor_id(),
        items: vec![SaleItemLine::from_qty_and_price(item_complete(), 15_000, 10_000).unwrap()],
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: [0xb1; UUID_LEN],
            credit_sales_entry_id: [0xb2; UUID_LEN],
        },
    };
    let body1 = encode_sale_body(&spec1).unwrap();
    let sale1_payload = encode_sale_payload(&spec1).unwrap();
    gdb.record(
        &mut session,
        &dev,
        &mut entropy,
        t(1),
        &SignedRecordInput {
            event_id: e1,
            schema: POS_M1_SCHEMA_VERSION,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &body1,
            occurred_at_micros: OCCURRED_AT_MICROS,
            cert_validity: cert_win,
            step_up: None,
        },
    )
    .unwrap();

    // Event 2: pending sale of 2.0000 units of item_complete (stays PENDING, included in fold)
    let e2 = EventId::from_bytes([0xe2; UUID_LEN]);
    let spec2 = SaleSpec {
        actor_id: test_actor_id(),
        items: vec![
            SaleItemLine::from_qty_and_price(item_complete(), 2 * QTY_SCALE, 10_000).unwrap(),
        ],
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: [0xb3; UUID_LEN],
            credit_sales_entry_id: [0xb4; UUID_LEN],
        },
    };
    let body2 = encode_sale_body(&spec2).unwrap();
    gdb.record(
        &mut session,
        &dev,
        &mut entropy,
        t(2),
        &SignedRecordInput {
            event_id: e2,
            schema: POS_M1_SCHEMA_VERSION,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &body2,
            occurred_at_micros: OCCURRED_AT_MICROS + 1_000_000,
            cert_validity: cert_win,
            step_up: None,
        },
    )
    .unwrap();

    // Event 3: sale that will be quarantined on server (must be excluded from fold)
    let e3 = EventId::from_bytes([0xe3; UUID_LEN]);
    let spec3 = SaleSpec {
        actor_id: test_actor_id(),
        items: vec![
            SaleItemLine::from_qty_and_price(item_complete(), 5 * QTY_SCALE, 10_000).unwrap(),
        ],
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: [0xb5; UUID_LEN],
            credit_sales_entry_id: [0xb6; UUID_LEN],
        },
    };
    let body3 = encode_sale_body(&spec3).unwrap();
    gdb.record(
        &mut session,
        &dev,
        &mut entropy,
        t(3),
        &SignedRecordInput {
            event_id: e3,
            schema: POS_M1_SCHEMA_VERSION,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &body3,
            occurred_at_micros: OCCURRED_AT_MICROS + 2_000_000,
            cert_validity: cert_win,
            step_up: None,
        },
    )
    .unwrap();

    // Reconcile server reply with server_now_micros ahead of local clock -> advances HLC
    let e1_preimage = device_preimage(
        &dev.device_id(),
        &e1,
        &Hash32::from_bytes(GENESIS_DEVICE_HEAD),
        OCCURRED_AT_MICROS,
        &sale1_payload,
    );
    let e1_head = next_device_head(&e1_preimage).unwrap();
    let server_now = OCCURRED_AT_MICROS + 60_000_000;
    let reply = SyncStatusReply {
        horizon: DeviceHorizon {
            device_head_hash: e1_head,
            last_accepted_occurred_at: Some(OCCURRED_AT_MICROS),
        },
        statuses: vec![SyncStatusEntry {
            event_id: e1,
            status: SyncEventStatus::Acked,
        }],
        server_now_micros: server_now,
    };
    gdb.reconcile_sync_status(&mut session, t(4), &reply)
        .unwrap();
    assert_eq!(gdb.last_local_occurred_at().unwrap(), Some(server_now));

    // Snapshot starts item_complete with 10.0000 units and item_incomplete without sku
    let snapshot = vec![
        CatalogCacheSnapshotItem {
            item_id: item_complete(),
            sku: Some("BRS-01".to_owned()),
            item_name: Some("Beras 5kg".to_owned()),
            selling_price_minor: Some(65_000),
            stock_qty_scaled: 100_000, // 10.0000
            is_active: true,
        },
        CatalogCacheSnapshotItem {
            item_id: item_incomplete(),
            sku: None,
            item_name: Some("Item Tanpa SKU".to_owned()),
            selling_price_minor: Some(5_000),
            stock_qty_scaled: 50_000,
            is_active: true,
        },
    ];

    let mut quarantined = BTreeSet::new();
    quarantined.insert(e3);

    let report = gdb
        .rebuild_projection_cache(&mut session, t(5), &snapshot, &quarantined)
        .unwrap();
    assert_eq!(report.snapshot_items_loaded, 2);
    assert_eq!(report.local_events_applied, 2);
    assert_eq!(report.excluded_events_count, 1);

    // 10.0000 - 1.5000 (e1) - 2.0000 (e2) = 6.5000 (65_000); e3 excluded
    let complete_row = gdb.catalog_cache_item(&item_complete()).unwrap().unwrap();
    assert_eq!(complete_row.stock_qty_scaled, 65_000);
    assert!(!complete_row.oversell_flag);

    // Active cashier catalog view filters out item_incomplete (sku IS NULL)
    let active_list = gdb.active_cashier_catalog_cache().unwrap();
    assert_eq!(active_list.len(), 1);
    assert_eq!(active_list[0].item_id, item_complete());

    // Record a local reversal of e1 and rebuild -> stock rises by +1.5000 to 8.0000 (80_000)
    let e4 = EventId::from_bytes([0xe4; UUID_LEN]);
    let approver = approver_signer();
    let rev_body = encode_sale_reversal_body(&SaleReversalSpec {
        actor_id: test_actor_id(),
        parent_event_id: e1,
        parent_sale_payload: &sale1_payload,
        replacement_entry_ids: vec![[0xb7; UUID_LEN], [0xb8; UUID_LEN]],
    })
    .unwrap();
    gdb.record(
        &mut session,
        &dev,
        &mut entropy,
        t(6),
        &SignedRecordInput {
            event_id: e4,
            schema: POS_M1_SCHEMA_VERSION,
            event_type: EVENT_TYPE_SALE_REVERSAL,
            body_cbor: &rev_body,
            occurred_at_micros: server_now + 1_000,
            cert_validity: cert_win,
            step_up: Some(StepUpApproval {
                approver_signer: &approver,
            }),
        },
    )
    .unwrap();

    gdb.rebuild_projection_cache(&mut session, t(7), &snapshot, &quarantined)
        .unwrap();
    let after_rev = gdb.catalog_cache_item(&item_complete()).unwrap().unwrap();
    assert_eq!(after_rev.stock_qty_scaled, 80_000);
    common::assert_blob_matches_cache(&tmp, &gdb.read_catalog_snapshot().unwrap().unwrap(), |id| {
        gdb.catalog_cache_item(id).unwrap()
    });
}

#[test]
fn epoch_checkpoint_plus_tail_and_local_outbox_matches_full_fold() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let mut session_epoch = fx.unlocked_session().unwrap();
    let dev = device_signer();
    let mut entropy = TestEntropy(19);
    let mut entropy_epoch = TestEntropy(29);
    let cert_win = cert_window();

    let tmp_full = TempDb::new("pos_m1_epoch_full");
    let mut gdb_full = GuardedDb::open(
        &tmp_full.0,
        &mut session,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    let tmp_epoch = TempDb::new("pos_m1_epoch_comp");
    let mut gdb_epoch = GuardedDb::open(
        &tmp_epoch.0,
        &mut session_epoch,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    // e1: sale 1.5000 (masuk checkpoint)
    let e1 = EventId::from_bytes([0xf1; UUID_LEN]);
    let spec1 = SaleSpec {
        actor_id: test_actor_id(),
        items: vec![SaleItemLine::from_qty_and_price(item_complete(), 15_000, 10_000).unwrap()],
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: [0xa1; UUID_LEN],
            credit_sales_entry_id: [0xa2; UUID_LEN],
        },
    };
    let body1 = encode_sale_body(&spec1).unwrap();
    let payload1 = encode_sale_payload(&spec1).unwrap();

    // e2: sale 2.5000 (masuk server tail seq=2)
    let e2 = EventId::from_bytes([0xf2; UUID_LEN]);
    let spec2 = SaleSpec {
        actor_id: test_actor_id(),
        items: vec![SaleItemLine::from_qty_and_price(item_complete(), 25_000, 10_000).unwrap()],
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: [0xa3; UUID_LEN],
            credit_sales_entry_id: [0xa4; UUID_LEN],
        },
    };
    let body2 = encode_sale_body(&spec2).unwrap();
    let payload2 = encode_sale_payload(&spec2).unwrap();

    // e3: local offline sale_reversal dari e1 (parent berada di dalam epoch checkpoint!)
    let e3 = EventId::from_bytes([0xf3; UUID_LEN]);
    let approver = approver_signer();
    let rev3_body = encode_sale_reversal_body(&SaleReversalSpec {
        actor_id: test_actor_id(),
        parent_event_id: e1,
        parent_sale_payload: &payload1,
        replacement_entry_ids: vec![[0xa5; UUID_LEN], [0xa6; UUID_LEN]],
    })
    .unwrap();

    // Full DB menyimpan e1, e2, e3 sebagai local events berurutan dari baseline kosong.
    gdb_full
        .record(
            &mut session,
            &dev,
            &mut entropy,
            t(1),
            &SignedRecordInput {
                event_id: e1,
                schema: POS_M1_SCHEMA_VERSION,
                event_type: EVENT_TYPE_SALE,
                body_cbor: &body1,
                occurred_at_micros: OCCURRED_AT_MICROS,
                cert_validity: cert_win,
                step_up: None,
            },
        )
        .unwrap();
    gdb_full
        .record(
            &mut session,
            &dev,
            &mut entropy,
            t(2),
            &SignedRecordInput {
                event_id: e2,
                schema: POS_M1_SCHEMA_VERSION,
                event_type: EVENT_TYPE_SALE,
                body_cbor: &body2,
                occurred_at_micros: OCCURRED_AT_MICROS + 1_000,
                cert_validity: cert_win,
                step_up: None,
            },
        )
        .unwrap();
    gdb_full
        .record(
            &mut session,
            &dev,
            &mut entropy,
            t(3),
            &SignedRecordInput {
                event_id: e3,
                schema: POS_M1_SCHEMA_VERSION,
                event_type: EVENT_TYPE_SALE_REVERSAL,
                body_cbor: &rev3_body,
                occurred_at_micros: OCCURRED_AT_MICROS + 2_000,
                cert_validity: cert_win,
                step_up: Some(StepUpApproval {
                    approver_signer: &approver,
                }),
            },
        )
        .unwrap();

    let baseline_meta = vec![CatalogCacheSnapshotItem {
        item_id: item_complete(),
        sku: Some("BRS-01".to_owned()),
        item_name: Some("Beras 5kg".to_owned()),
        selling_price_minor: Some(65_000),
        stock_qty_scaled: 0,
        is_active: true,
    }];
    gdb_full
        .rebuild_projection_cache(&mut session, t(4), &baseline_meta, &BTreeSet::new())
        .unwrap();

    // Epoch DB hanya memiliki local outbox e3, sedangkan e1 dikompaksi di checkpoint & e2 di server tail.
    gdb_epoch
        .record(
            &mut session_epoch,
            &dev,
            &mut entropy_epoch,
            t(1),
            &SignedRecordInput {
                event_id: e3,
                schema: POS_M1_SCHEMA_VERSION,
                event_type: EVENT_TYPE_SALE_REVERSAL,
                body_cbor: &rev3_body,
                occurred_at_micros: OCCURRED_AT_MICROS + 2_000,
                cert_validity: cert_win,
                step_up: Some(StepUpApproval {
                    approver_signer: &approver,
                }),
            },
        )
        .unwrap();

    let tenant_id = [0x99; UUID_LEN];
    let cp_items = vec![EpochCheckpointItem {
        item_id: item_complete(),
        positive_scaled: 0,
        negative_scaled: 15_000,
        net_stock_scaled: -15_000,
        oversell_flag: true,
    }];
    let cp_sales = vec![EpochCheckpointSale {
        sale_event_id: e1,
        state: EpochCheckpointSaleState::Active,
        sale_payload: Some(payload1),
    }];
    let hash = compute_checkpoint_snapshot_hash(
        &EpochSnapshotHeader {
            tenant_id: &tenant_id,
            projector_name: "pos_m1_catalog",
            epoch_seq: 1,
            frontier_us: OCCURRED_AT_MICROS + 500,
            offline_window_us: QUARANTINE_TTL_MICROS,
            last_server_seq: 1,
        },
        &cp_items,
        &cp_sales,
    )
    .unwrap();
    let checkpoint = CatalogCacheEpochCheckpoint {
        tenant_id,
        projector_name: "pos_m1_catalog".to_owned(),
        epoch_seq: 1,
        frontier_us: OCCURRED_AT_MICROS + 500,
        offline_window_us: QUARANTINE_TTL_MICROS,
        last_server_seq: 1,
        snapshot_hash: *hash.as_bytes(),
        metadata: baseline_meta,
        checkpoint_items: cp_items,
        checkpoint_sales: cp_sales,
    };
    let tail = vec![ServerTailEvent {
        seq: 2,
        event_id: e2,
        payload: payload2,
    }];

    gdb_epoch
        .rebuild_projection_cache_from_epoch(
            &mut session_epoch,
            t(2),
            Some(&checkpoint),
            &tail,
            &BTreeSet::new(),
        )
        .unwrap();

    assert_eq!(
        gdb_full.catalog_cache_item(&item_complete()).unwrap(),
        gdb_epoch.catalog_cache_item(&item_complete()).unwrap()
    );
    assert_eq!(
        gdb_epoch
            .catalog_cache_item(&item_complete())
            .unwrap()
            .unwrap()
            .stock_qty_scaled,
        -25_000
    );
    common::assert_blob_matches_cache(
        &tmp_epoch,
        &gdb_epoch.read_catalog_snapshot().unwrap().unwrap(),
        |id| gdb_epoch.catalog_cache_item(id).unwrap(),
    );
}
