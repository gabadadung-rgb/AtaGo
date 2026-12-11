//! LAN merged cashier projection contract (Fase 12A Tahap B2, RFC section 4.2, ADR-0142).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::collections::BTreeSet;

use atago_core::catalog_lww::{
    encode_catalog_item_upsert_payload, encode_catalog_price_update_payload, CatalogItemUpsertSpec,
    CatalogPriceUpdateSpec, LwwWatermark,
};
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    ED25519_SIG_LEN, KEY_DEVICE_ID, KEY_DEVICE_PREV_HASH, KEY_EVENT_ID, KEY_OCCURRED_AT,
    KEY_PAYLOAD, KEY_SIG_ACTOR_ED25519, KEY_SIG_ED25519, KEY_SIG_MLDSA65, MICROS_PER_SEC,
    MLDSA65_SIG_LEN, QUARANTINE_TTL_MICROS, UUID_LEN,
};
use atago_core::epoch_checkpoint::{
    compute_checkpoint_snapshot_hash, EpochCheckpointCatalogEntry, EpochCheckpointItem,
    EpochCheckpointSale, EpochCheckpointSaleState, EpochSnapshotHeader,
};
use atago_core::error::DomainError;
use atago_core::ids::{DeviceId, EventId, ItemId};
use atago_core::pos_m1::{
    encode_sale_body, encode_sale_payload, encode_sale_reversal_body, SaleItemLine, SaleJournalIds,
    SaleReversalSpec, SaleSpec, EVENT_TYPE_SALE, EVENT_TYPE_SALE_REVERSAL, POS_M1_SCHEMA_VERSION,
    QTY_SCALE,
};
use atago_core::signer::DeviceSignerPort;
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::inspect_query_text;
use atago_vault_sql::peer_store::{PeerEventInput, PeerEventStoreOutcome};
use atago_vault_sql::projection::{
    CatalogCacheEpochCheckpoint, CatalogCacheSnapshotItem, LwwCatalogEpochCheckpoint,
    LwwCatalogSnapshotItem, LwwServerTailEvent,
};
use atago_vault_sql::record::{SignedRecordInput, StepUpApproval};
use common::{
    actor_signer, approver_signer, device_signer, fixture, mldsa_signer, t, test_actor_id, TempDb,
    TestEntropy, DEK, OCCURRED_AT_MICROS,
};

fn cert_window() -> CertValidityWindow {
    CertValidityWindow::new(
        0,
        OCCURRED_AT_MICROS + 10 * 365 * 24 * 3600 * i64::try_from(MICROS_PER_SEC).unwrap(),
    )
    .unwrap()
}

fn item_a() -> ItemId {
    ItemId::from_bytes([0x11; UUID_LEN])
}

fn peer_device() -> DeviceId {
    DeviceId::from_bytes([0x55; UUID_LEN])
}

fn eid(b: u8) -> EventId {
    EventId::from_bytes([b; UUID_LEN])
}

fn sale_spec(qty_scaled: u64, entry_seed: u8) -> SaleSpec {
    SaleSpec {
        actor_id: test_actor_id(),
        items: vec![SaleItemLine::from_qty_and_price(item_a(), qty_scaled, 10_000).unwrap()],
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: [entry_seed; UUID_LEN],
            credit_sales_entry_id: [entry_seed.wrapping_add(1); UUID_LEN],
        },
    }
}

fn wrap_reversal_payload(
    parent_event_id: EventId,
    parent_sale_payload: &[u8],
    entry_seed: u8,
) -> Vec<u8> {
    let rev_body = encode_sale_reversal_body(&SaleReversalSpec {
        actor_id: test_actor_id(),
        parent_event_id,
        parent_sale_payload,
        replacement_entry_ids: vec![
            [entry_seed; UUID_LEN],
            [entry_seed.wrapping_add(1); UUID_LEN],
        ],
    })
    .unwrap();
    let body_val = decode_deterministic(&rev_body).unwrap();
    encode(&CborValue::Map(vec![
        ("body", body_val),
        ("schema", CborValue::Uint(POS_M1_SCHEMA_VERSION)),
        ("type", CborValue::Text(EVENT_TYPE_SALE_REVERSAL)),
    ]))
    .unwrap()
}

fn peer_envelope(
    dev: DeviceId,
    event_id: EventId,
    occurred_at_us: i64,
    payload_cbor: &[u8],
) -> Vec<u8> {
    let occurred = u64::try_from(occurred_at_us).unwrap();
    let sig_ed = [0x01u8; ED25519_SIG_LEN];
    let sig_ml = [0x02u8; MLDSA65_SIG_LEN];
    let sig_actor = [0x03u8; ED25519_SIG_LEN];
    encode(&CborValue::Map(vec![
        (KEY_EVENT_ID, CborValue::Bytes(event_id.as_bytes())),
        (KEY_DEVICE_ID, CborValue::Bytes(dev.as_bytes())),
        (KEY_DEVICE_PREV_HASH, CborValue::Bytes(&[0u8; 32])),
        (KEY_OCCURRED_AT, CborValue::Uint(occurred)),
        (KEY_PAYLOAD, CborValue::Bytes(payload_cbor)),
        (KEY_SIG_ED25519, CborValue::Bytes(&sig_ed)),
        (KEY_SIG_MLDSA65, CborValue::Bytes(&sig_ml)),
        (KEY_SIG_ACTOR_ED25519, CborValue::Bytes(&sig_actor)),
    ]))
    .unwrap()
}

fn put_peer(
    gdb: &GuardedDb<
        atago_core::signer::SoftwareEd25519ActorSigner,
        atago_core::signer::SoftwareMldsa65DeviceSigner,
    >,
    event_id: EventId,
    occurred_at_us: i64,
    payload_cbor: &[u8],
    clock_warning: bool,
) {
    let env = peer_envelope(peer_device(), event_id, occurred_at_us, payload_cbor);
    let outcome = gdb
        .store_peer_event(&PeerEventInput {
            device_id: peer_device(),
            event_id,
            occurred_at_micros: occurred_at_us,
            envelope_cbor: &env,
            received_at_micros: occurred_at_us,
            clock_warning,
        })
        .unwrap();
    assert_eq!(outcome, PeerEventStoreOutcome::Inserted);
}

fn qty_i64(units: i64) -> i64 {
    units * i64::try_from(QTY_SCALE).unwrap()
}

fn base_lww_snapshot(stock_qty_scaled: i64) -> Vec<LwwCatalogSnapshotItem> {
    vec![LwwCatalogSnapshotItem {
        item: CatalogCacheSnapshotItem {
            item_id: item_a(),
            sku: Some("BRS-01".to_owned()),
            item_name: Some("Beras 5kg".to_owned()),
            selling_price_minor: Some(65_000),
            stock_qty_scaled,
            is_active: true,
        },
        sku_wm: LwwWatermark::default(),
        item_name_wm: LwwWatermark::default(),
        price_wm: LwwWatermark::default(),
        is_active_wm: LwwWatermark::default(),
    }]
}

#[test]
fn merged_fold_combines_local_and_peer_sales_and_updates_oversell_flag() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("lan_b2_sales");
    let dev = device_signer();
    let mut entropy = TestEntropy(1);
    let mut gdb = GuardedDb::open(
        &tmp.0,
        &mut session,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    // Local sale: 3.0000 units
    let local_spec = sale_spec(3 * QTY_SCALE, 0xa1);
    let local_body = encode_sale_body(&local_spec).unwrap();
    gdb.record(
        &mut session,
        &dev,
        &mut entropy,
        t(1),
        &SignedRecordInput {
            event_id: eid(0x11),
            schema: POS_M1_SCHEMA_VERSION,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &local_body,
            occurred_at_micros: OCCURRED_AT_MICROS,
            cert_validity: cert_window(),
            step_up: None,
        },
    )
    .unwrap();

    // Peer sale: 2.5000 units (total sold = 5.5000; initial stock = 4.0000 -> -1.5000 oversell)
    let peer_payload = encode_sale_payload(&sale_spec(25_000, 0xb1)).unwrap();
    put_peer(
        &gdb,
        eid(0x12),
        OCCURRED_AT_MICROS + 500,
        &peer_payload,
        false,
    );

    let report = gdb
        .rebuild_projection_cache_with_lww(
            &mut session,
            t(2),
            &base_lww_snapshot(qty_i64(4)),
            &BTreeSet::new(),
        )
        .unwrap();
    assert_eq!(report.local_events_applied, 1);
    assert_eq!(report.peer_events_applied, 1);
    assert_eq!(report.excluded_events_count, 0);

    let row = gdb.catalog_cache_item(&item_a()).unwrap().unwrap();
    assert_eq!(row.stock_qty_scaled, -15_000);
    assert!(row.oversell_flag);
}

#[test]
fn merged_fold_does_not_double_count_peer_events_already_in_checkpoint_or_tail() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("lan_b2_dedup");
    let dev = device_signer();
    let mut gdb = GuardedDb::open(
        &tmp.0,
        &mut session,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    // Peer sale e_cp (1.0000) already in checkpoint; peer sale e_tail (2.0000) already in server_tail;
    // peer reversal e_rev_cp already compacted into checkpoint as Reversed; peer sale e_new (0.5000) un-synced.
    let e_cp = eid(0x21);
    let p_cp = encode_sale_payload(&sale_spec(QTY_SCALE, 0xc1)).unwrap();
    let e_rev_target = eid(0x22);
    let p_rev_target = encode_sale_payload(&sale_spec(3 * QTY_SCALE, 0xc3)).unwrap();
    let e_rev_cp = eid(0x23);
    let p_rev_cp = wrap_reversal_payload(e_rev_target, &p_rev_target, 0xc5);
    let e_tail = eid(0x24);
    let p_tail = encode_sale_payload(&sale_spec(2 * QTY_SCALE, 0xc7)).unwrap();
    let e_new = eid(0x25);
    let p_new = encode_sale_payload(&sale_spec(5_000, 0xc9)).unwrap();

    put_peer(&gdb, e_cp, OCCURRED_AT_MICROS, &p_cp, false);
    put_peer(
        &gdb,
        e_rev_target,
        OCCURRED_AT_MICROS + 100,
        &p_rev_target,
        false,
    );
    put_peer(&gdb, e_rev_cp, OCCURRED_AT_MICROS + 200, &p_rev_cp, false);
    put_peer(&gdb, e_tail, OCCURRED_AT_MICROS + 300, &p_tail, false);
    put_peer(&gdb, e_new, OCCURRED_AT_MICROS + 400, &p_new, false);

    let tenant_id = [0x99; UUID_LEN];
    let cp_items = vec![EpochCheckpointItem {
        item_id: item_a(),
        positive_scaled: 10 * QTY_SCALE as u128,
        negative_scaled: QTY_SCALE as u128, // only e_cp remains net sold (e_rev_target was reversed)
        net_stock_scaled: qty_i64(9),
        oversell_flag: false,
    }];
    let cp_sales = vec![
        EpochCheckpointSale {
            sale_event_id: e_cp,
            state: EpochCheckpointSaleState::Active,
            sale_payload: Some(p_cp),
        },
        EpochCheckpointSale {
            sale_event_id: e_rev_target,
            state: EpochCheckpointSaleState::Reversed,
            sale_payload: None,
        },
    ];
    let hash = compute_checkpoint_snapshot_hash(
        &EpochSnapshotHeader {
            tenant_id: &tenant_id,
            projector_name: "pos_m1_catalog",
            epoch_seq: 1,
            frontier_us: OCCURRED_AT_MICROS + 250,
            offline_window_us: QUARANTINE_TTL_MICROS,
            last_server_seq: 3,
        },
        &cp_items,
        &cp_sales,
    )
    .unwrap();
    let checkpoint = LwwCatalogEpochCheckpoint {
        base: CatalogCacheEpochCheckpoint {
            tenant_id,
            projector_name: "pos_m1_catalog".to_owned(),
            epoch_seq: 1,
            frontier_us: OCCURRED_AT_MICROS + 250,
            offline_window_us: QUARANTINE_TTL_MICROS,
            last_server_seq: 3,
            snapshot_hash: *hash.as_bytes(),
            metadata: vec![CatalogCacheSnapshotItem {
                item_id: item_a(),
                sku: Some("BRS-01".to_owned()),
                item_name: Some("Beras 5kg".to_owned()),
                selling_price_minor: Some(65_000),
                stock_qty_scaled: qty_i64(9),
                is_active: true,
            }],
            checkpoint_items: cp_items,
            checkpoint_sales: cp_sales,
        },
        catalog_lww: Vec::new(),
    };
    let tail = vec![LwwServerTailEvent {
        seq: 4,
        event_id: e_tail,
        occurred_at_us: OCCURRED_AT_MICROS + 300,
        payload: p_tail,
    }];

    let report = gdb
        .rebuild_projection_cache_from_epoch_lww(
            &mut session,
            t(1),
            Some(&checkpoint),
            &tail,
            &BTreeSet::new(),
        )
        .unwrap();
    assert_eq!(report.local_events_applied, 0);
    assert_eq!(report.peer_events_applied, 1); // only e_new
    assert_eq!(report.excluded_events_count, 0);

    // 9.0000 (checkpoint) - 2.0000 (tail) - 0.5000 (e_new) = 6.5000 (65_000)
    let row = gdb.catalog_cache_item(&item_a()).unwrap().unwrap();
    assert_eq!(row.stock_qty_scaled, 65_000);
}

#[test]
fn merged_fold_handles_cross_device_reversal_in_both_directions() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("lan_b2_xrev");
    let dev = device_signer();
    let approver = approver_signer();
    let mut entropy = TestEntropy(2);
    let mut gdb = GuardedDb::open(
        &tmp.0,
        &mut session,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    // Direction A: peer sale (t0) reversed by local reversal (t0 + 2000)
    let peer_sale_id = eid(0x31);
    let peer_sale_payload = encode_sale_payload(&sale_spec(2 * QTY_SCALE, 0xd1)).unwrap();
    put_peer(
        &gdb,
        peer_sale_id,
        OCCURRED_AT_MICROS,
        &peer_sale_payload,
        false,
    );

    let local_rev_body = encode_sale_reversal_body(&SaleReversalSpec {
        actor_id: test_actor_id(),
        parent_event_id: peer_sale_id,
        parent_sale_payload: &peer_sale_payload,
        replacement_entry_ids: vec![[0xd3; UUID_LEN], [0xd4; UUID_LEN]],
    })
    .unwrap();
    gdb.record(
        &mut session,
        &dev,
        &mut entropy,
        t(1),
        &SignedRecordInput {
            event_id: eid(0x32),
            schema: POS_M1_SCHEMA_VERSION,
            event_type: EVENT_TYPE_SALE_REVERSAL,
            body_cbor: &local_rev_body,
            occurred_at_micros: OCCURRED_AT_MICROS + 2_000,
            cert_validity: cert_window(),
            step_up: Some(StepUpApproval {
                approver_signer: &approver,
            }),
        },
    )
    .unwrap();

    // Direction B: local sale (t0 + 3000) reversed by peer reversal (t0 + 4000)
    let local_sale_id = eid(0x33);
    let local_sale_spec = sale_spec(3 * QTY_SCALE, 0xd5);
    let local_sale_body = encode_sale_body(&local_sale_spec).unwrap();
    let local_sale_payload = encode_sale_payload(&local_sale_spec).unwrap();
    gdb.record(
        &mut session,
        &dev,
        &mut entropy,
        t(2),
        &SignedRecordInput {
            event_id: local_sale_id,
            schema: POS_M1_SCHEMA_VERSION,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &local_sale_body,
            occurred_at_micros: OCCURRED_AT_MICROS + 3_000,
            cert_validity: cert_window(),
            step_up: None,
        },
    )
    .unwrap();

    let peer_rev_payload = wrap_reversal_payload(local_sale_id, &local_sale_payload, 0xd7);
    put_peer(
        &gdb,
        eid(0x34),
        OCCURRED_AT_MICROS + 4_000,
        &peer_rev_payload,
        false,
    );

    let report = gdb
        .rebuild_projection_cache_with_lww(
            &mut session,
            t(3),
            &base_lww_snapshot(qty_i64(10)),
            &BTreeSet::new(),
        )
        .unwrap();
    assert_eq!(report.local_events_applied, 2);
    assert_eq!(report.peer_events_applied, 2);
    assert_eq!(
        gdb.catalog_cache_item(&item_a())
            .unwrap()
            .unwrap()
            .stock_qty_scaled,
        qty_i64(10)
    );
}

#[test]
fn merged_fold_applies_strict_lww_across_local_and_peer() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("lan_b2_lww");
    let dev = device_signer();
    let approver = approver_signer();
    let mut entropy = TestEntropy(3);
    let mut gdb = GuardedDb::open(
        &tmp.0,
        &mut session,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    // Local upsert at t0: SKU="SKU-L", name="Nama Lokal", price=50_000
    let upsert_payload = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: test_actor_id(),
        item_id: item_a(),
        sku: Some("SKU-L".to_owned()),
        item_name: Some("Nama Lokal".to_owned()),
        selling_price_minor: Some(50_000),
        cost_price_minor: Some(30_000),
        payout_minor: None,
        is_active: Some(true),
    })
    .unwrap();
    let upsert_root = decode_deterministic(&upsert_payload).unwrap();
    let CborValue::Map(entries) = upsert_root else {
        panic!("map");
    };
    let body_val = entries
        .into_iter()
        .find_map(|(k, v)| (k == "body").then_some(v))
        .unwrap();
    let upsert_body = encode(&body_val).unwrap();
    gdb.record(
        &mut session,
        &dev,
        &mut entropy,
        t(1),
        &SignedRecordInput {
            event_id: eid(0x41),
            schema: 1,
            event_type: "catalog_item_upsert",
            body_cbor: &upsert_body,
            occurred_at_micros: OCCURRED_AT_MICROS,
            cert_validity: cert_window(),
            step_up: None,
        },
    )
    .unwrap();

    // Older peer price update at t0 - 100 (price=40_000) must lose;
    // Newer peer price update at t0 + 100 (price=55_000) must win.
    let old_peer_price = encode_catalog_price_update_payload(&CatalogPriceUpdateSpec {
        actor_id: test_actor_id(),
        item_id: item_a(),
        selling_price_minor: Some(40_000),
        cost_price_minor: None,
        payout_minor: None,
        is_active: None,
    })
    .unwrap();
    let new_peer_price = encode_catalog_price_update_payload(&CatalogPriceUpdateSpec {
        actor_id: test_actor_id(),
        item_id: item_a(),
        selling_price_minor: Some(55_000),
        cost_price_minor: None,
        payout_minor: None,
        is_active: None,
    })
    .unwrap();
    put_peer(
        &gdb,
        eid(0x42),
        OCCURRED_AT_MICROS - 100,
        &old_peer_price,
        false,
    );
    put_peer(
        &gdb,
        eid(0x43),
        OCCURRED_AT_MICROS + 100,
        &new_peer_price,
        false,
    );

    // Ensure step-up approver unused warning does not happen (also test local price update at t0 + 50 loses to t0 + 100)
    let mid_local_price = encode_catalog_price_update_payload(&CatalogPriceUpdateSpec {
        actor_id: test_actor_id(),
        item_id: item_a(),
        selling_price_minor: Some(52_000),
        cost_price_minor: None,
        payout_minor: None,
        is_active: None,
    })
    .unwrap();
    let mid_root = decode_deterministic(&mid_local_price).unwrap();
    let CborValue::Map(m_entries) = mid_root else {
        panic!("map");
    };
    let mid_body_val = m_entries
        .into_iter()
        .find_map(|(k, v)| (k == "body").then_some(v))
        .unwrap();
    let mid_body = encode(&mid_body_val).unwrap();
    gdb.record(
        &mut session,
        &dev,
        &mut entropy,
        t(2),
        &SignedRecordInput {
            event_id: eid(0x44),
            schema: 1,
            event_type: "catalog_price_update",
            body_cbor: &mid_body,
            occurred_at_micros: OCCURRED_AT_MICROS + 50,
            cert_validity: cert_window(),
            step_up: Some(StepUpApproval {
                approver_signer: &approver,
            }),
        },
    )
    .unwrap();

    let report = gdb
        .rebuild_projection_cache_with_lww(&mut session, t(3), &[], &BTreeSet::new())
        .unwrap();
    assert_eq!(report.local_events_applied, 2);
    assert_eq!(report.peer_events_applied, 2);

    let row = gdb.catalog_cache_item(&item_a()).unwrap().unwrap();
    assert_eq!(row.sku.as_deref(), Some("SKU-L"));
    assert_eq!(row.item_name.as_deref(), Some("Nama Lokal"));
    assert_eq!(row.selling_price_minor, Some(55_000));

    let legacy_ddl = inspect_query_text(
        &tmp.0,
        &DEK,
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'catalog_projection_cache'",
    )
    .unwrap();
    assert!(legacy_ddl.is_none());
    let ddl = inspect_query_text(
        &tmp.0,
        &DEK,
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'catalog_snapshot_blob'",
    )
    .unwrap()
    .unwrap();
    assert!(!ddl.contains("cost_price"));
    assert!(!ddl.contains("margin"));
    assert!(!ddl.contains("payout"));
    common::assert_blob_matches_cache(&tmp, &gdb.read_catalog_snapshot().unwrap().unwrap(), |id| {
        gdb.catalog_cache_item(id).unwrap()
    });
}

#[test]
fn merged_fold_excludes_clock_warning_quarantined_and_orphan_peer_reversals() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("lan_b2_exclude");
    let dev = device_signer();
    let mut gdb = GuardedDb::open(
        &tmp.0,
        &mut session,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    // 1. clock_warning peer price + sale -> must be excluded
    let warned_price = encode_catalog_price_update_payload(&CatalogPriceUpdateSpec {
        actor_id: test_actor_id(),
        item_id: item_a(),
        selling_price_minor: Some(999_000),
        cost_price_minor: None,
        payout_minor: None,
        is_active: None,
    })
    .unwrap();
    let warned_sale = encode_sale_payload(&sale_spec(9 * QTY_SCALE, 0xe1)).unwrap();
    put_peer(
        &gdb,
        eid(0x51),
        OCCURRED_AT_MICROS + 90_000_000,
        &warned_price,
        true,
    );
    put_peer(
        &gdb,
        eid(0x52),
        OCCURRED_AT_MICROS + 90_001_000,
        &warned_sale,
        true,
    );

    // 2. quarantined peer sale -> must be excluded
    let q_id = eid(0x53);
    let q_sale = encode_sale_payload(&sale_spec(5 * QTY_SCALE, 0xe3)).unwrap();
    put_peer(&gdb, q_id, OCCURRED_AT_MICROS + 1_000, &q_sale, false);

    // 3. orphan peer reversal (parent missing) -> skipped safely, counted in excluded
    let missing_parent = eid(0x5f);
    let missing_parent_payload = encode_sale_payload(&sale_spec(QTY_SCALE, 0xe5)).unwrap();
    let orphan_rev = wrap_reversal_payload(missing_parent, &missing_parent_payload, 0xe7);
    put_peer(
        &gdb,
        eid(0x54),
        OCCURRED_AT_MICROS + 2_000,
        &orphan_rev,
        false,
    );

    // 4. valid peer sale (1.0000) -> applied
    let valid_sale = encode_sale_payload(&sale_spec(QTY_SCALE, 0xe9)).unwrap();
    put_peer(
        &gdb,
        eid(0x55),
        OCCURRED_AT_MICROS + 500,
        &valid_sale,
        false,
    );

    let mut quarantined = BTreeSet::new();
    quarantined.insert(q_id);

    let report = gdb
        .rebuild_projection_cache_with_lww(
            &mut session,
            t(1),
            &base_lww_snapshot(qty_i64(10)),
            &quarantined,
        )
        .unwrap();
    assert_eq!(report.peer_events_applied, 1);
    assert_eq!(report.excluded_events_count, 4);

    let row = gdb.catalog_cache_item(&item_a()).unwrap().unwrap();
    assert_eq!(row.stock_qty_scaled, qty_i64(9));
    assert_eq!(row.selling_price_minor, Some(65_000));
}

#[test]
fn merged_fold_fails_closed_when_peer_row_time_differs_from_envelope() {
    let fx = fixture().unwrap();
    let mut session = fx.unlocked_session().unwrap();
    let tmp = TempDb::new("lan_b2_tamper");
    let dev = device_signer();
    let gdb = GuardedDb::open(
        &tmp.0,
        &mut session,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    let payload = encode_sale_payload(&sale_spec(QTY_SCALE, 0xf1)).unwrap();
    let env = peer_envelope(peer_device(), eid(0x61), OCCURRED_AT_MICROS, &payload);
    let outcome = gdb
        .store_peer_event(&PeerEventInput {
            device_id: peer_device(),
            event_id: eid(0x61),
            occurred_at_micros: OCCURRED_AT_MICROS + 1,
            envelope_cbor: &env,
            received_at_micros: OCCURRED_AT_MICROS,
            clock_warning: false,
        })
        .unwrap();
    assert_eq!(outcome, PeerEventStoreOutcome::Inserted);

    let mut gdb = gdb;
    let err = gdb
        .rebuild_projection_cache_with_lww(&mut session, t(1), &[], &BTreeSet::new())
        .unwrap_err();
    assert_eq!(err, DomainError::DatabaseCorrupt);
}

#[test]
fn merged_epoch_plus_tail_local_and_peer_matches_full_fold_bit_identically() {
    let fx = fixture().unwrap();
    let mut s_full = fx.unlocked_session().unwrap();
    let mut s_ep = fx.unlocked_session().unwrap();
    let dev = device_signer();
    let mut ent_full = TestEntropy(4);
    let mut ent_ep = TestEntropy(5);

    let tmp_full = TempDb::new("lan_b2_parity_full");
    let mut gdb_full = GuardedDb::open(
        &tmp_full.0,
        &mut s_full,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    let tmp_ep = TempDb::new("lan_b2_parity_ep");
    let mut gdb_ep = GuardedDb::open(
        &tmp_ep.0,
        &mut s_ep,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )
    .unwrap();

    // e1: local sale (in checkpoint)
    let e1 = eid(0x71);
    let s1 = sale_spec(15_000, 0x11);
    let b1 = encode_sale_body(&s1).unwrap();
    let p1 = encode_sale_payload(&s1).unwrap();
    gdb_full
        .record(
            &mut s_full,
            &dev,
            &mut ent_full,
            t(1),
            &SignedRecordInput {
                event_id: e1,
                schema: POS_M1_SCHEMA_VERSION,
                event_type: EVENT_TYPE_SALE,
                body_cbor: &b1,
                occurred_at_micros: OCCURRED_AT_MICROS,
                cert_validity: cert_window(),
                step_up: None,
            },
        )
        .unwrap();

    // e2: peer price upsert in server_tail + peer table
    let e2 = eid(0x72);
    let p2 = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: test_actor_id(),
        item_id: item_a(),
        sku: Some("BRS-02".to_owned()),
        item_name: Some("Beras Premium".to_owned()),
        selling_price_minor: Some(70_000),
        cost_price_minor: None,
        payout_minor: None,
        is_active: Some(true),
    })
    .unwrap();
    put_peer(&gdb_full, e2, OCCURRED_AT_MICROS + 100, &p2, false);
    put_peer(&gdb_ep, e2, OCCURRED_AT_MICROS + 100, &p2, false);

    // e3: un-synced local sale (in both)
    let e3 = eid(0x73);
    let s3 = sale_spec(20_000, 0x13);
    let b3 = encode_sale_body(&s3).unwrap();
    for (g, sess, ent) in [
        (&mut gdb_full, &mut s_full, &mut ent_full),
        (&mut gdb_ep, &mut s_ep, &mut ent_ep),
    ] {
        g.record(
            sess,
            &dev,
            ent,
            t(2),
            &SignedRecordInput {
                event_id: e3,
                schema: POS_M1_SCHEMA_VERSION,
                event_type: EVENT_TYPE_SALE,
                body_cbor: &b3,
                occurred_at_micros: OCCURRED_AT_MICROS + 200,
                cert_validity: cert_window(),
                step_up: None,
            },
        )
        .unwrap();
    }

    // e4: un-synced peer sale (in both)
    let e4 = eid(0x74);
    let p4 = encode_sale_payload(&sale_spec(5_000, 0x15)).unwrap();
    put_peer(&gdb_full, e4, OCCURRED_AT_MICROS + 300, &p4, false);
    put_peer(&gdb_ep, e4, OCCURRED_AT_MICROS + 300, &p4, false);

    gdb_full
        .rebuild_projection_cache_with_lww(&mut s_full, t(3), &[], &BTreeSet::new())
        .unwrap();

    let tenant_id = [0x99; UUID_LEN];
    let cp_items = vec![EpochCheckpointItem {
        item_id: item_a(),
        positive_scaled: 0,
        negative_scaled: 15_000,
        net_stock_scaled: -15_000,
        oversell_flag: true,
    }];
    let cp_sales = vec![EpochCheckpointSale {
        sale_event_id: e1,
        state: EpochCheckpointSaleState::Active,
        sale_payload: Some(p1),
    }];
    let hash = compute_checkpoint_snapshot_hash(
        &EpochSnapshotHeader {
            tenant_id: &tenant_id,
            projector_name: "pos_m1_catalog",
            epoch_seq: 1,
            frontier_us: OCCURRED_AT_MICROS + 50,
            offline_window_us: QUARANTINE_TTL_MICROS,
            last_server_seq: 1,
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
            frontier_us: OCCURRED_AT_MICROS + 50,
            offline_window_us: QUARANTINE_TTL_MICROS,
            last_server_seq: 1,
            snapshot_hash: *hash.as_bytes(),
            metadata: Vec::new(),
            checkpoint_items: cp_items,
            checkpoint_sales: cp_sales,
        },
        catalog_lww: vec![EpochCheckpointCatalogEntry {
            item_id: item_a(),
            sku: None,
            sku_hlc_us: 0,
            sku_event_id: eid(0),
            item_name: None,
            item_name_hlc_us: 0,
            item_name_event_id: eid(0),
            selling_price_minor: None,
            price_hlc_us: 0,
            price_event_id: eid(0),
            is_active: true,
            is_active_hlc_us: 0,
            is_active_event_id: eid(0),
        }],
    };
    let tail = vec![LwwServerTailEvent {
        seq: 2,
        event_id: e2,
        occurred_at_us: OCCURRED_AT_MICROS + 100,
        payload: p2,
    }];

    let rep = gdb_ep
        .rebuild_projection_cache_from_epoch_lww(
            &mut s_ep,
            t(3),
            Some(&cp),
            &tail,
            &BTreeSet::new(),
        )
        .unwrap();
    assert_eq!(rep.local_events_applied, 1);
    assert_eq!(rep.peer_events_applied, 1);
    assert_eq!(
        gdb_full.catalog_cache_item(&item_a()).unwrap(),
        gdb_ep.catalog_cache_item(&item_a()).unwrap()
    );
    common::assert_blob_matches_cache(
        &tmp_ep,
        &gdb_ep.read_catalog_snapshot().unwrap().unwrap(),
        |id| gdb_ep.catalog_cache_item(id).unwrap(),
    );
}
