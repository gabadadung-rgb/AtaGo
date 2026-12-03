//! Red-phase contract tests for Fase 10A (`ADR-0135`):
//! - `catalog_item_upsert` & `catalog_price_update` deterministic CBOR (`StrictLww`, `Forbidden` journal)
//! - General non-POS reversal journal multiset inversion (`ADR-0024`, `ADR-0121`)
//! - Owner quarantine dismiss preimage (`ADR-0041`) & v2 epoch checkpoint digest (`ADR-0134`)

use atago_core::catalog_lww::{
    compute_margin_minor, encode_catalog_item_upsert_payload, encode_catalog_price_update_payload,
    is_newer_lww, parse_catalog_item_upsert_payload, parse_catalog_price_update_payload,
    register_catalog_lww_types, CatalogItemUpsertSpec, CatalogPriceUpdateSpec, LwwWatermark,
    CATALOG_SCHEMA_VERSION, EVENT_TYPE_CATALOG_ITEM_UPSERT, EVENT_TYPE_CATALOG_PRICE_UPDATE,
    MAX_CATALOG_SKU_BYTES,
};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    DISMISS_QUARANTINE_ACTION, KEY_ACTOR_ID, KEY_BODY, KEY_SCHEMA, KEY_TYPE,
    QUARANTINE_DISMISS_PREFIX, QUARANTINE_RELEASE_PREFIX,
};
use atago_core::decision::RejectCode;
use atago_core::epoch_checkpoint::{
    compute_checkpoint_snapshot_hash_v2, EpochCheckpointCatalogEntry, EpochCheckpointCostEntry,
    EpochCheckpointItem, EpochCheckpointJournalEvent, EpochCheckpointSaleState,
    EpochSnapshotHeader,
};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, EventId, ItemId};
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::payload_shape::check_payload_bytes;
use atago_core::quarantine_release::{
    quarantine_dismiss_preimage, verify_quarantine_dismiss_signature, QuarantineDismissCommand,
};
use atago_core::reversal_check::verify_general_reversal_journal;
use atago_core::type_registry::{JournalPolicy, TimePolicy, TypeRegistry};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn id_with(tag: u8, seq: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0] = tag;
    out[8..16].copy_from_slice(&seq.to_be_bytes());
    out
}

#[test]
fn catalog_registry_enforces_strict_lww_and_forbidden_journal() -> TestResult {
    let mut registry = TypeRegistry::new();
    register_catalog_lww_types(&mut registry)?;

    assert!(!registry.requires_step_up(EVENT_TYPE_CATALOG_ITEM_UPSERT));
    assert!(registry.requires_step_up(EVENT_TYPE_CATALOG_PRICE_UPDATE));
    assert_eq!(
        registry.time_policy(EVENT_TYPE_CATALOG_ITEM_UPSERT),
        TimePolicy::StrictLww
    );
    assert_eq!(
        registry.time_policy(EVENT_TYPE_CATALOG_PRICE_UPDATE),
        TimePolicy::StrictLww
    );
    assert_eq!(
        registry.journal_policy(EVENT_TYPE_CATALOG_ITEM_UPSERT),
        JournalPolicy::Forbidden
    );
    assert_eq!(
        registry.journal_policy(EVENT_TYPE_CATALOG_PRICE_UPDATE),
        JournalPolicy::Forbidden
    );

    let payload = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: ActorId::from_bytes(id_with(0x11, 1)),
        item_id: ItemId::from_bytes(id_with(0x22, 1)),
        sku: Some("KOPI-01".to_owned()),
        item_name: Some("Kopi Hitam".to_owned()),
        selling_price_minor: Some(5_000),
        cost_price_minor: Some(3_000),
        payout_minor: None,
        is_active: Some(true),
    })?;
    let view =
        check_payload_bytes(&payload).map_err(|code| format!("unexpected reject: {code:?}"))?;
    assert_eq!(view.schema, CATALOG_SCHEMA_VERSION);
    assert_eq!(view.event_type, EVENT_TYPE_CATALOG_ITEM_UPSERT);
    Ok(())
}

#[test]
fn catalog_item_upsert_roundtrip_and_invalid_shape_rejections() -> TestResult {
    let actor_id = ActorId::from_bytes(id_with(0x11, 2));
    let item_id = ItemId::from_bytes(id_with(0x22, 2));

    let partial = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id,
        item_id,
        sku: Some("TEH-01".to_owned()),
        item_name: None,
        selling_price_minor: None,
        cost_price_minor: None,
        payout_minor: Some(500),
        is_active: None,
    })?;
    let decoded = parse_catalog_item_upsert_payload(&partial)?;
    assert_eq!(decoded.item_id, item_id);
    assert_eq!(decoded.sku.as_deref(), Some("TEH-01"));
    assert_eq!(decoded.item_name, None);
    assert_eq!(decoded.payout_minor, Some(500));

    let empty_err = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id,
        item_id,
        sku: None,
        item_name: None,
        selling_price_minor: None,
        cost_price_minor: None,
        payout_minor: None,
        is_active: None,
    });
    assert!(empty_err.is_err());

    let neg_price = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id,
        item_id,
        sku: None,
        item_name: Some("Teh Manis".to_owned()),
        selling_price_minor: Some(-1),
        cost_price_minor: None,
        payout_minor: None,
        is_active: None,
    });
    assert!(neg_price.is_err());

    let oversize_sku = "A".repeat(MAX_CATALOG_SKU_BYTES + 1);
    let too_long = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id,
        item_id,
        sku: Some(oversize_sku),
        item_name: None,
        selling_price_minor: None,
        cost_price_minor: None,
        payout_minor: None,
        is_active: None,
    });
    assert!(too_long.is_err());

    // Root map with CBOR float64 (0xfb 1.5) inside body.selling_price_minor must fail
    let mut body_with_float = Vec::new();
    body_with_float.push(0xa3); // 3-entry map: actor_id, item_id, selling_price_minor
    body_with_float.extend_from_slice(b"\x67item_id\x50");
    body_with_float.extend_from_slice(item_id.as_bytes());
    body_with_float.extend_from_slice(b"\x68actor_id\x50");
    body_with_float.extend_from_slice(actor_id.as_bytes());
    body_with_float
        .extend_from_slice(b"\x73selling_price_minor\xfb\x3f\xf8\x00\x00\x00\x00\x00\x00");
    let mut with_float = vec![0xa3, 0x64, b'b', b'o', b'd', b'y'];
    with_float.extend_from_slice(&body_with_float);
    with_float.extend_from_slice(b"\x64type\x73catalog_item_upsert\x66schema\x01");
    assert_eq!(check_payload_bytes(&with_float), Err(RejectCode::Malformed));
    assert!(parse_catalog_item_upsert_payload(&with_float).is_err());
    let unknown_key_cbor = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(CATALOG_SCHEMA_VERSION)),
        (KEY_TYPE, CborValue::Text(EVENT_TYPE_CATALOG_ITEM_UPSERT)),
        (
            KEY_BODY,
            CborValue::Map(vec![
                (KEY_ACTOR_ID, CborValue::Bytes(actor_id.as_bytes())),
                ("item_id", CborValue::Bytes(item_id.as_bytes())),
                ("sku", CborValue::Text("SKU-1")),
                ("extra_field", CborValue::Uint(1)),
            ]),
        ),
    ]))?;
    assert!(parse_catalog_item_upsert_payload(&unknown_key_cbor).is_err());
    assert_eq!(RejectCode::Malformed, RejectCode::Malformed);
    Ok(())
}

#[test]
fn catalog_price_update_and_lww_tie_breaker_work() -> TestResult {
    let actor_id = ActorId::from_bytes(id_with(0x11, 3));
    let item_id = ItemId::from_bytes(id_with(0x22, 3));
    let bytes = encode_catalog_price_update_payload(&CatalogPriceUpdateSpec {
        actor_id,
        item_id,
        selling_price_minor: Some(12_000),
        cost_price_minor: Some(8_500),
        payout_minor: Some(1_000),
        is_active: Some(true),
    })?;
    let parsed = parse_catalog_price_update_payload(&bytes)?;
    assert_eq!(parsed.selling_price_minor, Some(12_000));
    assert_eq!(parsed.cost_price_minor, Some(8_500));
    assert_eq!(parsed.payout_minor, Some(1_000));
    assert_eq!(parsed.is_active, Some(true));

    assert_eq!(compute_margin_minor(12_000, 8_500)?, 3_500);
    assert_eq!(compute_margin_minor(7_000, 8_500)?, -1_500);
    assert!(compute_margin_minor(i64::MIN, 1).is_err());

    let ev_low = EventId::from_bytes(id_with(0x01, 1));
    let ev_high = EventId::from_bytes(id_with(0x02, 1));
    let wm = LwwWatermark {
        hlc_us: 1_000,
        event_id: ev_low,
    };
    assert!(!is_newer_lww(999, &ev_high, &wm));
    assert!(is_newer_lww(1_001, &ev_low, &wm));
    assert!(is_newer_lww(1_000, &ev_high, &wm));
    assert!(!is_newer_lww(1_000, &ev_low, &wm));
    Ok(())
}

#[test]
fn general_reversal_journal_enforces_exact_multiset_side_inversion() -> TestResult {
    let parent = vec![
        JournalRow {
            entry_id: id_with(0xe1, 1),
            account_code: "SUPPLIES".to_owned(),
            side: JournalSide::Debit,
            amount_minor: 10_000,
        },
        JournalRow {
            entry_id: id_with(0xe1, 2),
            account_code: "FEE".to_owned(),
            side: JournalSide::Debit,
            amount_minor: 500,
        },
        JournalRow {
            entry_id: id_with(0xe1, 3),
            account_code: "CASH".to_owned(),
            side: JournalSide::Credit,
            amount_minor: 10_500,
        },
    ];
    let valid_rev = vec![
        JournalRow {
            entry_id: id_with(0xe2, 1),
            account_code: "CASH".to_owned(),
            side: JournalSide::Debit,
            amount_minor: 10_500,
        },
        JournalRow {
            entry_id: id_with(0xe2, 2),
            account_code: "SUPPLIES".to_owned(),
            side: JournalSide::Credit,
            amount_minor: 10_000,
        },
        JournalRow {
            entry_id: id_with(0xe2, 3),
            account_code: "FEE".to_owned(),
            side: JournalSide::Credit,
            amount_minor: 500,
        },
    ];
    verify_general_reversal_journal(&parent, &valid_rev)?;

    let mut unflipped = valid_rev.clone();
    if let Some(first) = unflipped.get_mut(0) {
        first.side = JournalSide::Credit;
    }
    assert!(verify_general_reversal_journal(&parent, &unflipped).is_err());

    let mut wrong_amt = valid_rev.clone();
    if let Some(first) = wrong_amt.get_mut(0) {
        first.amount_minor = 10_400;
    }
    assert!(verify_general_reversal_journal(&parent, &wrong_amt).is_err());

    let mut reused_id = valid_rev;
    if let Some(first) = reused_id.get_mut(0) {
        first.entry_id = id_with(0xe1, 1);
    }
    assert!(verify_general_reversal_journal(&parent, &reused_id).is_err());
    Ok(())
}

#[test]
fn quarantine_dismiss_preimage_and_v2_checkpoint_hash_contract() -> TestResult {
    assert_eq!(DISMISS_QUARANTINE_ACTION, "dismiss_quarantine");
    assert_ne!(QUARANTINE_DISMISS_PREFIX, QUARANTINE_RELEASE_PREFIX);

    let tenant = id_with(0x01, 1);
    let dismiss_id = id_with(0x02, 1);
    let actor = ActorId::from_bytes(id_with(0x03, 1));
    let evs = [EventId::from_bytes(id_with(0x04, 1))];
    let cmd = QuarantineDismissCommand {
        tenant_id: &tenant,
        dismiss_id: &dismiss_id,
        actor_id: &actor,
        issued_at_micros: 1_750_000_000_000_000,
        reason: "DUPLICATE_REVERSAL",
        event_ids: &evs,
    };
    let pre = quarantine_dismiss_preimage(&cmd)?;
    assert!(pre.starts_with(QUARANTINE_DISMISS_PREFIX));
    assert!(verify_quarantine_dismiss_signature(&cmd, &[0u8; 32], &[0u8; 64]).is_err());

    let empty_reason = QuarantineDismissCommand {
        reason: "  ",
        ..cmd
    };
    assert!(quarantine_dismiss_preimage(&empty_reason).is_err());

    let empty_evs = QuarantineDismissCommand {
        event_ids: &[],
        ..cmd
    };
    assert!(matches!(
        quarantine_dismiss_preimage(&empty_evs),
        Err(DomainError::EmptyReleaseEventList)
    ));

    let hdr = EpochSnapshotHeader {
        tenant_id: &tenant,
        projector_name: "pos_m1_catalog",
        epoch_seq: 1,
        frontier_us: 1_000,
        offline_window_us: 7_776_000_000_000,
        last_server_seq: 2,
    };
    let cat_a = EpochCheckpointCatalogEntry {
        item_id: ItemId::from_bytes(id_with(0x55, 1)),
        sku: Some("SKU-A".to_owned()),
        sku_hlc_us: 100,
        sku_event_id: evs[0],
        item_name: Some("Item A".to_owned()),
        item_name_hlc_us: 100,
        item_name_event_id: evs[0],
        selling_price_minor: Some(5_000),
        price_hlc_us: 100,
        price_event_id: evs[0],
        is_active: true,
        is_active_hlc_us: 100,
        is_active_event_id: evs[0],
    };
    let cost_a = EpochCheckpointCostEntry {
        item_id: cat_a.item_id,
        cost_price_minor: Some(3_000),
        selling_price_minor: Some(5_000),
        margin_minor: Some(2_000),
        payout_minor: 0,
        cost_hlc_us: 100,
        cost_event_id: evs[0],
        price_hlc_us: 100,
        price_event_id: evs[0],
        payout_hlc_us: 0,
        payout_event_id: EventId::from_bytes([0u8; 16]),
    };
    let j_a = EpochCheckpointJournalEvent {
        event_id: evs[0],
        state: EpochCheckpointSaleState::Active,
        entries: vec![],
    };
    let h1 = compute_checkpoint_snapshot_hash_v2(
        &hdr,
        &[] as &[EpochCheckpointItem],
        &[],
        std::slice::from_ref(&cat_a),
        std::slice::from_ref(&cost_a),
        std::slice::from_ref(&j_a),
    )?;
    let h2 = compute_checkpoint_snapshot_hash_v2(&hdr, &[], &[], &[cat_a], &[cost_a], &[j_a])?;
    assert_eq!(h1, h2);
    Ok(())
}
