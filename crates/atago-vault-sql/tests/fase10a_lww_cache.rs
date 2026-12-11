//! Integration tests for Fase 10A (`ADR-0135`) local LWW catalog cache,
//! strict zero-HPP isolation in SQLCipher, exclusion rules, and epoch+tail parity.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::collections::BTreeSet;

use atago_core::catalog_lww::{
    encode_catalog_item_upsert_payload, encode_catalog_price_update_payload, CatalogItemUpsertSpec,
    CatalogPriceUpdateSpec, LwwWatermark, CATALOG_SCHEMA_VERSION, EVENT_TYPE_CATALOG_ITEM_UPSERT,
    EVENT_TYPE_CATALOG_PRICE_UPDATE,
};
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    GENESIS_DEVICE_HEAD, KEY_BODY, MICROS_PER_SEC, QUARANTINE_TTL_MICROS, UUID_LEN,
};
use atago_core::decision::RejectCode;
use atago_core::device_head::next_device_head;
use atago_core::epoch_checkpoint::{
    compute_checkpoint_snapshot_hash, EpochCheckpointCatalogEntry, EpochCheckpointItem,
    EpochCheckpointSale, EpochCheckpointSaleState, EpochSnapshotHeader,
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
use atago_vault_sql::inspect_query_text;
use atago_vault_sql::projection::{
    CatalogCacheEpochCheckpoint, CatalogCacheSnapshotItem, LwwCatalogEpochCheckpoint,
    LwwCatalogSnapshotItem, LwwServerTailEvent,
};
use atago_vault_sql::record::{SignedRecordInput, StepUpApproval};
use atago_vault_sql::recovery::{DeviceHorizon, SyncEventStatus, SyncStatusEntry, SyncStatusReply};
use common::{
    actor_signer, approver_signer, device_signer, fixture, mldsa_signer, t, test_actor_id, TempDb,
    TestEntropy, DEK, OCCURRED_AT_MICROS,
};

fn lookup<'v, 'a>(entries: &'v [(&str, CborValue<'a>)], key: &str) -> Option<&'v CborValue<'a>> {
    entries.iter().find_map(|(k, v)| (*k == key).then_some(v))
}

fn cert_window() -> CertValidityWindow {
    CertValidityWindow::new(
        0,
        OCCURRED_AT_MICROS + 10 * 365 * 24 * 3600 * i64::try_from(MICROS_PER_SEC).unwrap(),
    )
    .unwrap()
}

fn body_from_payload(payload: &[u8]) -> Vec<u8> {
    let root = decode_deterministic(payload).unwrap();
    let CborValue::Map(entries) = root else {
        panic!("expected payload map");
    };
    let body_val = lookup(&entries, KEY_BODY).unwrap();
    encode(body_val).unwrap()
}

#[test]
fn lww_out_of_order_tie_break_and_strict_zero_hpp_in_sqlcipher() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("fase10a_lww_tie");
    let dev = device_signer();
    let approver = approver_signer();
    let mut entropy = TestEntropy(11);
    let cert_win = cert_window();

    let mut gdb = GuardedDb::open(
        &tmp.0,
        &mut session,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    let legacy_table = inspect_query_text(
        &tmp.0,
        &DEK,
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'catalog_projection_cache'",
    )
    .unwrap();
    assert!(legacy_table.is_none());
    let cols = inspect_query_text(
        &tmp.0,
        &DEK,
        "SELECT group_concat(name, ',') FROM pragma_table_info('catalog_snapshot_blob')",
    )
    .unwrap()
    .unwrap();
    assert!(!cols.contains("cost_price_minor"));
    assert!(!cols.contains("margin_minor"));
    assert!(!cols.contains("payout_minor"));

    let item_a = ItemId::from_bytes([0x11; UUID_LEN]);
    let item_b = ItemId::from_bytes([0x22; UUID_LEN]);

    let e_upsert = EventId::from_bytes([0x40; UUID_LEN]);
    let p_upsert = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: test_actor_id(),
        item_id: item_a,
        sku: Some("KOPI-ARABIKA".to_owned()),
        item_name: Some("Kopi Arabika 250g".to_owned()),
        selling_price_minor: Some(45_000),
        cost_price_minor: Some(28_000),
        payout_minor: Some(5_000),
        is_active: Some(true),
    })
    .unwrap();
    gdb.record(
        &mut session,
        &dev,
        &mut entropy,
        t(1),
        &SignedRecordInput {
            event_id: e_upsert,
            schema: CATALOG_SCHEMA_VERSION,
            event_type: EVENT_TYPE_CATALOG_ITEM_UPSERT,
            body_cbor: &body_from_payload(&p_upsert),
            occurred_at_micros: OCCURRED_AT_MICROS,
            cert_validity: cert_win,
            step_up: None,
        },
    )
    .unwrap();

    let e_price = EventId::from_bytes([0x50; UUID_LEN]);
    let p_price = encode_catalog_price_update_payload(&CatalogPriceUpdateSpec {
        actor_id: test_actor_id(),
        item_id: item_a,
        selling_price_minor: Some(42_000),
        cost_price_minor: Some(48_000),
        payout_minor: Some(1_000),
        is_active: Some(true),
    })
    .unwrap();
    gdb.record(
        &mut session,
        &dev,
        &mut entropy,
        t(2),
        &SignedRecordInput {
            event_id: e_price,
            schema: CATALOG_SCHEMA_VERSION,
            event_type: EVENT_TYPE_CATALOG_PRICE_UPDATE,
            body_cbor: &body_from_payload(&p_price),
            occurred_at_micros: OCCURRED_AT_MICROS + 10_000,
            cert_validity: cert_win,
            step_up: Some(StepUpApproval {
                approver_signer: &approver,
            }),
        },
    )
    .unwrap();

    let e_b_low = EventId::from_bytes([0x10; UUID_LEN]);
    let p_b_low = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: test_actor_id(),
        item_id: item_b,
        sku: Some("TEH-LAMA".to_owned()),
        item_name: Some("Teh Hijau".to_owned()),
        selling_price_minor: Some(12_000),
        cost_price_minor: Some(7_000),
        payout_minor: Some(0),
        is_active: Some(true),
    })
    .unwrap();
    gdb.record(
        &mut session,
        &dev,
        &mut entropy,
        t(3),
        &SignedRecordInput {
            event_id: e_b_low,
            schema: CATALOG_SCHEMA_VERSION,
            event_type: EVENT_TYPE_CATALOG_ITEM_UPSERT,
            body_cbor: &body_from_payload(&p_b_low),
            occurred_at_micros: OCCURRED_AT_MICROS + 20_000,
            cert_validity: cert_win,
            step_up: None,
        },
    )
    .unwrap();

    let snapshot = vec![
        LwwCatalogSnapshotItem {
            item: CatalogCacheSnapshotItem {
                item_id: item_a,
                sku: Some("KOPI-OLD-SNAP".to_owned()),
                item_name: Some("Nama Lama".to_owned()),
                selling_price_minor: Some(55_000),
                stock_qty_scaled: 20_000,
                is_active: false,
            },
            sku_wm: LwwWatermark {
                hlc_us: OCCURRED_AT_MICROS - 1_000,
                event_id: EventId::from_bytes([0x01; UUID_LEN]),
            },
            item_name_wm: LwwWatermark {
                hlc_us: OCCURRED_AT_MICROS - 1_000,
                event_id: EventId::from_bytes([0x01; UUID_LEN]),
            },
            price_wm: LwwWatermark {
                hlc_us: OCCURRED_AT_MICROS + 99_000,
                event_id: EventId::from_bytes([0xff; UUID_LEN]),
            },
            is_active_wm: LwwWatermark {
                hlc_us: OCCURRED_AT_MICROS - 1_000,
                event_id: EventId::from_bytes([0x01; UUID_LEN]),
            },
        },
        LwwCatalogSnapshotItem {
            item: CatalogCacheSnapshotItem {
                item_id: item_b,
                sku: Some("TEH-TIE-WIN".to_owned()),
                item_name: Some("Teh Hijau Premium".to_owned()),
                selling_price_minor: Some(15_000),
                stock_qty_scaled: 30_000,
                is_active: true,
            },
            sku_wm: LwwWatermark {
                hlc_us: OCCURRED_AT_MICROS + 20_000,
                event_id: EventId::from_bytes([0x90; UUID_LEN]),
            },
            item_name_wm: LwwWatermark {
                hlc_us: OCCURRED_AT_MICROS + 20_000,
                event_id: EventId::from_bytes([0x90; UUID_LEN]),
            },
            price_wm: LwwWatermark {
                hlc_us: OCCURRED_AT_MICROS + 20_000,
                event_id: EventId::from_bytes([0x90; UUID_LEN]),
            },
            is_active_wm: LwwWatermark {
                hlc_us: OCCURRED_AT_MICROS + 20_000,
                event_id: EventId::from_bytes([0x90; UUID_LEN]),
            },
        },
    ];

    let report = gdb
        .rebuild_projection_cache_with_lww(&mut session, t(4), &snapshot, &BTreeSet::new())
        .unwrap();
    assert_eq!(report.local_events_applied, 3);

    let row_a = gdb.catalog_cache_item(&item_a).unwrap().unwrap();
    assert_eq!(row_a.sku.as_deref(), Some("KOPI-ARABIKA"));
    assert_eq!(row_a.item_name.as_deref(), Some("Kopi Arabika 250g"));
    assert_eq!(row_a.selling_price_minor, Some(55_000));
    assert!(row_a.is_active);

    let row_b = gdb.catalog_cache_item(&item_b).unwrap().unwrap();
    assert_eq!(row_b.sku.as_deref(), Some("TEH-TIE-WIN"));
    assert_eq!(row_b.item_name.as_deref(), Some("Teh Hijau Premium"));
    assert_eq!(row_b.selling_price_minor, Some(15_000));
    common::assert_blob_matches_cache(&tmp, &gdb.read_catalog_snapshot().unwrap().unwrap(), |id| {
        gdb.catalog_cache_item(id).unwrap()
    });
}

#[test]
fn lww_excludes_rejected_superseded_needs_recovery_and_quarantined() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("fase10a_lww_excl");
    let dev = device_signer();
    let approver = approver_signer();
    let mut entropy = TestEntropy(21);
    let cert_win = cert_window();

    let mut gdb = GuardedDb::open(
        &tmp.0,
        &mut session,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    let item = ItemId::from_bytes([0x33; UUID_LEN]);
    let p1 = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: test_actor_id(),
        item_id: item,
        sku: Some("VALID-SKU".to_owned()),
        item_name: Some("Item Valid".to_owned()),
        selling_price_minor: Some(10_000),
        cost_price_minor: None,
        payout_minor: None,
        is_active: Some(true),
    })
    .unwrap();
    let p_bad_price = |price: i64| {
        body_from_payload(
            &encode_catalog_price_update_payload(&CatalogPriceUpdateSpec {
                actor_id: test_actor_id(),
                item_id: item,
                selling_price_minor: Some(price),
                cost_price_minor: None,
                payout_minor: None,
                is_active: Some(true),
            })
            .unwrap(),
        )
    };

    let e1 = EventId::from_bytes([0xa1; UUID_LEN]);
    gdb.record(
        &mut session,
        &dev,
        &mut entropy,
        t(1),
        &SignedRecordInput {
            event_id: e1,
            schema: CATALOG_SCHEMA_VERSION,
            event_type: EVENT_TYPE_CATALOG_ITEM_UPSERT,
            body_cbor: &body_from_payload(&p1),
            occurred_at_micros: OCCURRED_AT_MICROS,
            cert_validity: cert_win,
            step_up: None,
        },
    )
    .unwrap();

    let e2 = EventId::from_bytes([0xa2; UUID_LEN]);
    gdb.record(
        &mut session,
        &dev,
        &mut entropy,
        t(2),
        &SignedRecordInput {
            event_id: e2,
            schema: CATALOG_SCHEMA_VERSION,
            event_type: EVENT_TYPE_CATALOG_PRICE_UPDATE,
            body_cbor: &p_bad_price(99_999),
            occurred_at_micros: OCCURRED_AT_MICROS + 1_000,
            cert_validity: cert_win,
            step_up: Some(StepUpApproval {
                approver_signer: &approver,
            }),
        },
    )
    .unwrap();

    let e3 = EventId::from_bytes([0xa3; UUID_LEN]);
    gdb.record(
        &mut session,
        &dev,
        &mut entropy,
        t(3),
        &SignedRecordInput {
            event_id: e3,
            schema: CATALOG_SCHEMA_VERSION,
            event_type: EVENT_TYPE_CATALOG_PRICE_UPDATE,
            body_cbor: &p_bad_price(88_888),
            occurred_at_micros: OCCURRED_AT_MICROS + 2_000,
            cert_validity: cert_win,
            step_up: Some(StepUpApproval {
                approver_signer: &approver,
            }),
        },
    )
    .unwrap();

    let e1_head = next_device_head(&device_preimage(
        &dev.device_id(),
        &e1,
        &Hash32::from_bytes(GENESIS_DEVICE_HEAD),
        OCCURRED_AT_MICROS,
        &p1,
    ))
    .unwrap();
    let reply = SyncStatusReply {
        horizon: DeviceHorizon {
            device_head_hash: e1_head,
            last_accepted_occurred_at: Some(OCCURRED_AT_MICROS),
        },
        statuses: vec![
            SyncStatusEntry {
                event_id: e1,
                status: SyncEventStatus::Acked,
            },
            SyncStatusEntry {
                event_id: e2,
                status: SyncEventStatus::Rejected(RejectCode::ClockDrift),
            },
            SyncStatusEntry {
                event_id: e3,
                status: SyncEventStatus::Missing,
            },
        ],
        server_now_micros: OCCURRED_AT_MICROS + 5_000,
    };
    gdb.reconcile_sync_status(&mut session, t(4), &reply)
        .unwrap();

    let rep1 = gdb
        .rebuild_projection_cache_with_lww(&mut session, t(5), &[], &BTreeSet::new())
        .unwrap();
    assert_eq!(rep1.local_events_applied, 1);
    assert_eq!(rep1.excluded_events_count, 2);
    assert_eq!(
        gdb.catalog_cache_item(&item)
            .unwrap()
            .unwrap()
            .selling_price_minor,
        Some(10_000)
    );

    gdb.abandon_recovery_event(&mut session, t(6), e3).unwrap();
    let e4 = EventId::from_bytes([0xa4; UUID_LEN]);
    gdb.record(
        &mut session,
        &dev,
        &mut entropy,
        t(7),
        &SignedRecordInput {
            event_id: e4,
            schema: CATALOG_SCHEMA_VERSION,
            event_type: EVENT_TYPE_CATALOG_PRICE_UPDATE,
            body_cbor: &p_bad_price(77_777),
            occurred_at_micros: OCCURRED_AT_MICROS + 6_000,
            cert_validity: cert_win,
            step_up: Some(StepUpApproval {
                approver_signer: &approver,
            }),
        },
    )
    .unwrap();
    let mut quarantined = BTreeSet::new();
    quarantined.insert(e4);
    let rep2 = gdb
        .rebuild_projection_cache_with_lww(&mut session, t(8), &[], &quarantined)
        .unwrap();
    assert_eq!(rep2.local_events_applied, 1);
    assert_eq!(rep2.excluded_events_count, 3);
    assert_eq!(
        gdb.catalog_cache_item(&item)
            .unwrap()
            .unwrap()
            .selling_price_minor,
        Some(10_000)
    );
}

#[test]
fn lww_epoch_checkpoint_plus_tail_and_local_outbox_matches_full_fold() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let mut session_epoch = fx.unlocked_session().unwrap();
    let dev = device_signer();
    let approver = approver_signer();
    let mut entropy = TestEntropy(31);
    let mut entropy_epoch = TestEntropy(41);
    let cert_win = cert_window();

    let tmp_full = TempDb::new("fase10a_epoch_full");
    let mut gdb_full = GuardedDb::open(
        &tmp_full.0,
        &mut session,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();
    let tmp_epoch = TempDb::new("fase10a_epoch_comp");
    let mut gdb_epoch = GuardedDb::open(
        &tmp_epoch.0,
        &mut session_epoch,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    let item = ItemId::from_bytes([0x55; UUID_LEN]);
    let e1_upsert = EventId::from_bytes([0xc1; UUID_LEN]);
    let p1_upsert = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: test_actor_id(),
        item_id: item,
        sku: Some("MIE-01".to_owned()),
        item_name: Some("Mie Goreng".to_owned()),
        selling_price_minor: Some(3_500),
        cost_price_minor: Some(2_500),
        payout_minor: Some(0),
        is_active: Some(true),
    })
    .unwrap();

    let e2_sale = EventId::from_bytes([0xc2; UUID_LEN]);
    let s2_spec = SaleSpec {
        actor_id: test_actor_id(),
        items: vec![SaleItemLine::from_qty_and_price(item, 2 * QTY_SCALE, 3_500).unwrap()],
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: [0xd1; UUID_LEN],
            credit_sales_entry_id: [0xd2; UUID_LEN],
        },
    };
    let b2_sale = encode_sale_body(&s2_spec).unwrap();
    let p2_sale = encode_sale_payload(&s2_spec).unwrap();

    let e3_price = EventId::from_bytes([0xc3; UUID_LEN]);
    let p3_price = encode_catalog_price_update_payload(&CatalogPriceUpdateSpec {
        actor_id: test_actor_id(),
        item_id: item,
        selling_price_minor: Some(4_000),
        cost_price_minor: Some(2_700),
        payout_minor: None,
        is_active: Some(true),
    })
    .unwrap();

    let e4_rev = EventId::from_bytes([0xc4; UUID_LEN]);
    let b4_rev = encode_sale_reversal_body(&SaleReversalSpec {
        actor_id: test_actor_id(),
        parent_event_id: e2_sale,
        parent_sale_payload: &p2_sale,
        replacement_entry_ids: vec![[0xd3; UUID_LEN], [0xd4; UUID_LEN]],
    })
    .unwrap();

    for (idx, (id, schema, etype, body, ts, step)) in [
        (
            e1_upsert,
            CATALOG_SCHEMA_VERSION,
            EVENT_TYPE_CATALOG_ITEM_UPSERT,
            body_from_payload(&p1_upsert),
            OCCURRED_AT_MICROS,
            None,
        ),
        (
            e2_sale,
            POS_M1_SCHEMA_VERSION,
            EVENT_TYPE_SALE,
            b2_sale,
            OCCURRED_AT_MICROS + 1_000,
            None,
        ),
        (
            e3_price,
            CATALOG_SCHEMA_VERSION,
            EVENT_TYPE_CATALOG_PRICE_UPDATE,
            body_from_payload(&p3_price),
            OCCURRED_AT_MICROS + 2_000,
            Some(StepUpApproval {
                approver_signer: &approver,
            }),
        ),
        (
            e4_rev,
            POS_M1_SCHEMA_VERSION,
            EVENT_TYPE_SALE_REVERSAL,
            b4_rev.clone(),
            OCCURRED_AT_MICROS + 3_000,
            Some(StepUpApproval {
                approver_signer: &approver,
            }),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        gdb_full
            .record(
                &mut session,
                &dev,
                &mut entropy,
                t(u64::try_from(idx + 1).unwrap()),
                &SignedRecordInput {
                    event_id: id,
                    schema,
                    event_type: etype,
                    body_cbor: &body,
                    occurred_at_micros: ts,
                    cert_validity: cert_win,
                    step_up: step,
                },
            )
            .unwrap();
    }
    gdb_full
        .rebuild_projection_cache_with_lww(&mut session, t(10), &[], &BTreeSet::new())
        .unwrap();

    gdb_epoch
        .record(
            &mut session_epoch,
            &dev,
            &mut entropy_epoch,
            t(1),
            &SignedRecordInput {
                event_id: e4_rev,
                schema: POS_M1_SCHEMA_VERSION,
                event_type: EVENT_TYPE_SALE_REVERSAL,
                body_cbor: &b4_rev,
                occurred_at_micros: OCCURRED_AT_MICROS + 3_000,
                cert_validity: cert_win,
                step_up: Some(StepUpApproval {
                    approver_signer: &approver,
                }),
            },
        )
        .unwrap();

    let tenant_id = [0x88; UUID_LEN];
    let cp_items = vec![EpochCheckpointItem {
        item_id: item,
        positive_scaled: 0,
        negative_scaled: 2 * u128::from(QTY_SCALE),
        net_stock_scaled: -2 * i64::try_from(QTY_SCALE).unwrap(),
        oversell_flag: true,
    }];
    let cp_sales = vec![EpochCheckpointSale {
        sale_event_id: e2_sale,
        state: EpochCheckpointSaleState::Active,
        sale_payload: Some(p2_sale),
    }];
    let base_hash = compute_checkpoint_snapshot_hash(
        &EpochSnapshotHeader {
            tenant_id: &tenant_id,
            projector_name: "pos_m1_catalog",
            epoch_seq: 1,
            frontier_us: OCCURRED_AT_MICROS + 1_500,
            offline_window_us: QUARANTINE_TTL_MICROS,
            last_server_seq: 2,
        },
        &cp_items,
        &cp_sales,
    )
    .unwrap();
    let cp = LwwCatalogEpochCheckpoint {
        base: CatalogCacheEpochCheckpoint {
            tenant_id,
            projector_name: "pos_m1_catalog".to_owned(),
            epoch_seq: 1,
            frontier_us: OCCURRED_AT_MICROS + 1_500,
            offline_window_us: QUARANTINE_TTL_MICROS,
            last_server_seq: 2,
            snapshot_hash: *base_hash.as_bytes(),
            metadata: vec![],
            checkpoint_items: cp_items,
            checkpoint_sales: cp_sales,
        },
        catalog_lww: vec![EpochCheckpointCatalogEntry {
            item_id: item,
            sku: Some("MIE-01".to_owned()),
            sku_hlc_us: OCCURRED_AT_MICROS,
            sku_event_id: e1_upsert,
            item_name: Some("Mie Goreng".to_owned()),
            item_name_hlc_us: OCCURRED_AT_MICROS,
            item_name_event_id: e1_upsert,
            selling_price_minor: Some(3_500),
            price_hlc_us: OCCURRED_AT_MICROS,
            price_event_id: e1_upsert,
            is_active: true,
            is_active_hlc_us: OCCURRED_AT_MICROS,
            is_active_event_id: e1_upsert,
        }],
    };
    let tail = vec![LwwServerTailEvent {
        seq: 3,
        event_id: e3_price,
        occurred_at_us: OCCURRED_AT_MICROS + 2_000,
        payload: p3_price,
    }];

    gdb_epoch
        .rebuild_projection_cache_from_epoch_lww(
            &mut session_epoch,
            t(2),
            Some(&cp),
            &tail,
            &BTreeSet::new(),
        )
        .unwrap();

    assert_eq!(
        gdb_full.catalog_cache_item(&item).unwrap(),
        gdb_epoch.catalog_cache_item(&item).unwrap()
    );
    assert_eq!(
        gdb_full.active_cashier_catalog_cache().unwrap(),
        gdb_epoch.active_cashier_catalog_cache().unwrap()
    );
    let final_row = gdb_epoch.catalog_cache_item(&item).unwrap().unwrap();
    assert_eq!(final_row.selling_price_minor, Some(4_000));
    assert_eq!(final_row.stock_qty_scaled, 0);
    assert!(!final_row.oversell_flag);
    common::assert_blob_matches_cache(
        &tmp_epoch,
        &gdb_epoch.read_catalog_snapshot().unwrap().unwrap(),
        |id| gdb_epoch.catalog_cache_item(id).unwrap(),
    );
}
