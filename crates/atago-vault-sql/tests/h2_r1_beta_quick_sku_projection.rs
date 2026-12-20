//! Integration tests for `H2-R1-beta` create-only `quick_sku_create` local projection,
//! out-of-order sale preservation, and 3-point HPP guard (`ADR-0176` Rev. 3 D3d, D2).
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::float_arithmetic,
    clippy::fallible_impl_from
)]

mod common;

use atago_core::catalog_lww::{
    encode_catalog_item_upsert_payload, CatalogItemUpsertSpec, LwwWatermark,
    CATALOG_SCHEMA_VERSION, EVENT_TYPE_CATALOG_ITEM_UPSERT,
};
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::clock_drift_check::CertValidityWindow;
use atago_core::constants::{
    GENESIS_DEVICE_HEAD, KEY_BODY, KEY_PAYLOAD, KEY_SCHEMA, KEY_TYPE, MICROS_PER_SEC, UUID_LEN,
};
use atago_core::error::DomainError;
use atago_core::ids::{DeviceId, EventId, Hash32, ItemId};
use atago_core::pos_m1::{
    encode_sale_body, SaleItemLine, SaleJournalIds, SaleSpec, EVENT_TYPE_SALE,
    POS_M1_SCHEMA_VERSION, QTY_SCALE,
};
use atago_core::quick_sku_create::{
    encode_quick_sku_create_body, encode_quick_sku_create_payload, format_quick_sku_code,
    QuickSkuCreateSpec, EVENT_TYPE_QUICK_SKU_CREATE, QUICK_SKU_CREATE_SCHEMA_VERSION,
};
use atago_core::signer::{
    DeviceSignerPort, SoftwareEd25519ActorSigner, SoftwareEd25519DeviceSigner,
    SoftwareMldsa65DeviceSigner,
};
use atago_core::vault_unlock::VaultSessionPort;
use atago_vault_sql::guarded::GuardedDb;
use atago_vault_sql::hpp_guard::{
    validate_zero_hpp_envelope_bytes, validate_zero_hpp_payload_bytes,
};
use atago_vault_sql::peer_store::{
    PeerClockEffect, PeerEventInput, PeerEventStoreOutcome, VerifiedPeerStoreInput,
};
use atago_vault_sql::projection::{CatalogCacheSnapshotItem, LwwCatalogSnapshotItem};
use atago_vault_sql::record::SignedRecordInput;
use common::{
    actor_signer, device_signer, fixture, mldsa_signer, t, test_actor_id, TempDb, TestEntropy,
    OCCURRED_AT_MICROS,
};

fn cert_window() -> Result<CertValidityWindow, DomainError> {
    let year_us = 365 * 24 * 3600 * i64::try_from(MICROS_PER_SEC).unwrap_or(1_000_000);
    CertValidityWindow::new(0, OCCURRED_AT_MICROS + 10 * year_us)
}

fn body_from_payload(payload: &[u8]) -> Result<Vec<u8>, DomainError> {
    let root = decode_deterministic(payload)?;
    let CborValue::Map(entries) = root else {
        return Err(DomainError::MalformedCbor);
    };
    let body = entries
        .iter()
        .find_map(|(k, v)| (*k == KEY_BODY).then_some(v))
        .ok_or(DomainError::MalformedCbor)?;
    encode(body)
}

struct QuickSkuFixture<'a> {
    now_secs: u64,
    event_id: EventId,
    occurred_at_micros: i64,
    item_id: ItemId,
    name: &'a str,
    price_minor: i64,
}

fn record_quick_sku<V: VaultSessionPort>(
    gdb: &mut GuardedDb<SoftwareEd25519ActorSigner, SoftwareMldsa65DeviceSigner>,
    session: &mut V,
    dev: &SoftwareEd25519DeviceSigner,
    entropy: &mut TestEntropy,
    req: QuickSkuFixture<'_>,
) -> Result<(String, Vec<u8>), DomainError> {
    let sku = format_quick_sku_code(&req.item_id);
    let body = encode_quick_sku_create_body(&QuickSkuCreateSpec {
        actor_id: test_actor_id(),
        item_id: req.item_id,
        sku: sku.clone(),
        item_name: req.name.to_owned(),
        selling_price_minor: req.price_minor,
    })?;
    gdb.record(
        session,
        dev,
        entropy,
        t(req.now_secs),
        &SignedRecordInput {
            event_id: req.event_id,
            schema: QUICK_SKU_CREATE_SCHEMA_VERSION,
            event_type: EVENT_TYPE_QUICK_SKU_CREATE,
            body_cbor: &body,
            occurred_at_micros: req.occurred_at_micros,
            cert_validity: cert_window()?,
            step_up: None,
        },
    )?;
    Ok((sku, body))
}

#[test]
fn quick_sku_create_projects_new_item_and_is_create_only_noop() -> Result<(), DomainError> {
    let fx = fixture()?;
    let mut session = fx.unlocked_session()?;
    let tmp = TempDb::new("h2_r1_beta_create_only");
    let dev = device_signer();
    let mut entropy = TestEntropy(21);
    let mut gdb = GuardedDb::open(
        &tmp.0,
        &mut session,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )?;

    let new_item = ItemId::from_bytes([
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x47, 0x08, 0x89, 0x0a, 0x0b, 0x0c, 0xde, 0xad, 0xbe,
        0xef,
    ]);
    let snap_item = ItemId::from_bytes([0x33; UUID_LEN]);
    let upsert_item = ItemId::from_bytes([0x44; UUID_LEN]);

    let (expected_sku, _) = record_quick_sku(
        &mut gdb,
        &mut session,
        &dev,
        &mut entropy,
        QuickSkuFixture {
            now_secs: 1,
            event_id: EventId::from_bytes([0x51; UUID_LEN]),
            occurred_at_micros: OCCURRED_AT_MICROS,
            item_id: new_item,
            name: "Teh Kotak Melati",
            price_minor: 5_000,
        },
    )?;
    assert_eq!(expected_sku, "QSKU-DEADBEEF");

    // Existing item via catalog_item_upsert must not be overwritten by later quick_sku_create.
    let upsert_payload = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: test_actor_id(),
        item_id: upsert_item,
        sku: Some("BERAS-5KG".to_owned()),
        item_name: Some("Beras Premium 5kg".to_owned()),
        selling_price_minor: Some(72_000),
        cost_price_minor: None,
        payout_minor: None,
        is_active: Some(true),
    })?;
    gdb.record(
        &mut session,
        &dev,
        &mut entropy,
        t(2),
        &SignedRecordInput {
            event_id: EventId::from_bytes([0x52; UUID_LEN]),
            schema: CATALOG_SCHEMA_VERSION,
            event_type: EVENT_TYPE_CATALOG_ITEM_UPSERT,
            body_cbor: &body_from_payload(&upsert_payload)?,
            occurred_at_micros: OCCURRED_AT_MICROS + 1_000,
            cert_validity: cert_window()?,
            step_up: None,
        },
    )?;
    let _ = record_quick_sku(
        &mut gdb,
        &mut session,
        &dev,
        &mut entropy,
        QuickSkuFixture {
            now_secs: 3,
            event_id: EventId::from_bytes([0x53; UUID_LEN]),
            occurred_at_micros: OCCURRED_AT_MICROS + 9_000,
            item_id: upsert_item,
            name: "Nama Palsu Override",
            price_minor: 1_000,
        },
    )?;
    // Later quick_sku_create targeting snapshot item must also be a complete no-op.
    let _ = record_quick_sku(
        &mut gdb,
        &mut session,
        &dev,
        &mut entropy,
        QuickSkuFixture {
            now_secs: 4,
            event_id: EventId::from_bytes([0x54; UUID_LEN]),
            occurred_at_micros: OCCURRED_AT_MICROS + 10_000,
            item_id: snap_item,
            name: "Snapshot Override",
            price_minor: 999,
        },
    )?;

    let snapshot = vec![LwwCatalogSnapshotItem {
        item: CatalogCacheSnapshotItem {
            item_id: snap_item,
            sku: Some("SNAP-01".to_owned()),
            item_name: Some("Minyak Goreng 1L".to_owned()),
            selling_price_minor: Some(18_000),
            stock_qty_scaled: 5 * i64::try_from(QTY_SCALE).unwrap_or(10_000),
            is_active: false,
        },
        sku_wm: LwwWatermark::default(),
        item_name_wm: LwwWatermark::default(),
        price_wm: LwwWatermark::default(),
        is_active_wm: LwwWatermark::default(),
    }];
    let _ = gdb.rebuild_projection_cache_with_lww(
        &mut session,
        t(5),
        &snapshot,
        &std::collections::BTreeSet::new(),
    )?;

    let created = gdb
        .catalog_cache_item(&new_item)?
        .ok_or(DomainError::DatabaseCorrupt)?;
    assert_eq!(created.sku.as_deref(), Some("QSKU-DEADBEEF"));
    assert_eq!(created.item_name.as_deref(), Some("Teh Kotak Melati"));
    assert_eq!(created.selling_price_minor, Some(5_000));
    assert!(created.is_active);

    let upserted = gdb
        .catalog_cache_item(&upsert_item)?
        .ok_or(DomainError::DatabaseCorrupt)?;
    assert_eq!(upserted.sku.as_deref(), Some("BERAS-5KG"));
    assert_eq!(upserted.item_name.as_deref(), Some("Beras Premium 5kg"));
    assert_eq!(upserted.selling_price_minor, Some(72_000));
    assert!(upserted.is_active);

    let snapped = gdb
        .catalog_cache_item(&snap_item)?
        .ok_or(DomainError::DatabaseCorrupt)?;
    assert_eq!(snapped.sku.as_deref(), Some("SNAP-01"));
    assert_eq!(snapped.item_name.as_deref(), Some("Minyak Goreng 1L"));
    assert_eq!(snapped.selling_price_minor, Some(18_000));
    assert!(!snapped.is_active);
    Ok(())
}

#[test]
fn out_of_order_sale_then_quick_sku_create_preserves_stock_and_oversell() -> Result<(), DomainError>
{
    let fx = fixture()?;
    let mut session = fx.unlocked_session()?;
    let tmp = TempDb::new("h2_r1_beta_ooo");
    let dev = device_signer();
    let mut entropy = TestEntropy(29);
    let mut gdb = GuardedDb::open(
        &tmp.0,
        &mut session,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )?;

    let item_id = ItemId::from_bytes([0x66; UUID_LEN]);
    let line = SaleItemLine::from_qty_and_price(item_id, QTY_SCALE, 12_000)?;
    let sale_body = encode_sale_body(&SaleSpec {
        actor_id: test_actor_id(),
        items: vec![line],
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: [0xA4; UUID_LEN],
            credit_sales_entry_id: [0xA5; UUID_LEN],
        },
    })?;
    gdb.record(
        &mut session,
        &dev,
        &mut entropy,
        t(1),
        &SignedRecordInput {
            event_id: EventId::from_bytes([0x71; UUID_LEN]),
            schema: POS_M1_SCHEMA_VERSION,
            event_type: EVENT_TYPE_SALE,
            body_cbor: &sale_body,
            occurred_at_micros: OCCURRED_AT_MICROS,
            cert_validity: cert_window()?,
            step_up: None,
        },
    )?;

    let (expected_sku, _) = record_quick_sku(
        &mut gdb,
        &mut session,
        &dev,
        &mut entropy,
        QuickSkuFixture {
            now_secs: 2,
            event_id: EventId::from_bytes([0x72; UUID_LEN]),
            occurred_at_micros: OCCURRED_AT_MICROS + 5_000,
            item_id,
            name: "Kopi Susu Gula Aren",
            price_minor: 12_000,
        },
    )?;
    let _ = gdb.rebuild_projection_cache_with_lww(
        &mut session,
        t(3),
        &[],
        &std::collections::BTreeSet::new(),
    )?;

    let row = gdb
        .catalog_cache_item(&item_id)?
        .ok_or(DomainError::DatabaseCorrupt)?;
    assert_eq!(row.sku.as_deref(), Some(expected_sku.as_str()));
    assert_eq!(row.item_name.as_deref(), Some("Kopi Susu Gula Aren"));
    assert_eq!(row.selling_price_minor, Some(12_000));
    assert!(row.is_active);
    assert_eq!(
        row.stock_qty_scaled,
        -i64::try_from(QTY_SCALE).unwrap_or(10_000)
    );
    assert!(row.oversell_flag);
    Ok(())
}

#[test]
fn hpp_guard_accepts_clean_quick_sku_and_rejects_cost_field() -> Result<(), DomainError> {
    let fx = fixture()?;
    let mut session = fx.unlocked_session()?;
    let tmp = TempDb::new("h2_r1_beta_hpp");
    let dev = device_signer();
    let gdb = GuardedDb::open(
        &tmp.0,
        &mut session,
        dev.device_id(),
        actor_signer(),
        mldsa_signer(),
        t(0),
    )?;

    let item_id = ItemId::from_bytes([0x88; UUID_LEN]);
    let clean_sku = format_quick_sku_code(&item_id);
    let clean_payload = encode_quick_sku_create_payload(&QuickSkuCreateSpec {
        actor_id: test_actor_id(),
        item_id,
        sku: clean_sku.clone(),
        item_name: "Sabun Mandi Cair".to_owned(),
        selling_price_minor: 24_000,
    })?;
    validate_zero_hpp_payload_bytes(&clean_payload)?;

    let clean_env = encode(&CborValue::Map(vec![(
        KEY_PAYLOAD,
        CborValue::Bytes(&clean_payload),
    )]))?;
    validate_zero_hpp_envelope_bytes(&clean_env)?;

    let peer_outcome = gdb.store_verified_peer_event(&VerifiedPeerStoreInput {
        event: PeerEventInput {
            device_id: DeviceId::from_bytes([0x92; UUID_LEN]),
            event_id: EventId::from_bytes([0x91; UUID_LEN]),
            occurred_at_micros: OCCURRED_AT_MICROS,
            envelope_cbor: &clean_env,
            received_at_micros: OCCURRED_AT_MICROS,
            clock_warning: false,
        },
        expected_prev_head: Hash32::from_bytes(GENESIS_DEVICE_HEAD),
        next_head: Hash32::from_bytes([0x93; 32]),
        clock_effect: PeerClockEffect::Hold,
    })?;
    assert_eq!(peer_outcome, PeerEventStoreOutcome::Inserted);

    // Adversarial payload injecting `cost_price_minor` must fail closed at hpp_guard.
    let actor = test_actor_id();
    let bad_payload = encode(&CborValue::Map(vec![
        (
            KEY_BODY,
            CborValue::Map(vec![
                ("actor_id", CborValue::Bytes(actor.as_bytes())),
                ("cost_price_minor", CborValue::Uint(10_000)),
                ("item_id", CborValue::Bytes(item_id.as_bytes())),
                ("item_name", CborValue::Text("Sabun Mandi Cair")),
                ("selling_price_minor", CborValue::Uint(24_000)),
                ("sku", CborValue::Text(&clean_sku)),
            ]),
        ),
        (KEY_SCHEMA, CborValue::Uint(QUICK_SKU_CREATE_SCHEMA_VERSION)),
        (KEY_TYPE, CborValue::Text(EVENT_TYPE_QUICK_SKU_CREATE)),
    ]))?;
    assert_eq!(
        validate_zero_hpp_payload_bytes(&bad_payload),
        Err(DomainError::InvalidPosPayload)
    );
    let bad_env = encode(&CborValue::Map(vec![(
        KEY_PAYLOAD,
        CborValue::Bytes(&bad_payload),
    )]))?;
    assert_eq!(
        validate_zero_hpp_envelope_bytes(&bad_env),
        Err(DomainError::InvalidPosPayload)
    );
    Ok(())
}
