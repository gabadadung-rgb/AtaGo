//! Red-phase tests for Fase 10A (`ADR-0135`):
//! - Field-level LWW catalog & item_cost reducers (including negative loss margins & ties)
//! - General non-POS `JournalPolicy::Required` reversal verification
//! - `SealedEpochCheckpointV2` parity: `full_fold(0..N) == fold_v2(checkpoint + tail)`

use atago_core::catalog_lww::{
    encode_catalog_item_upsert_payload, encode_catalog_price_update_payload, CatalogItemUpsertSpec,
    CatalogPriceUpdateSpec,
};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, KEY_ACCOUNT_CODE, KEY_ACTOR_ID, KEY_AMOUNT_MINOR,
    KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID, KEY_REVERSAL_OF, MIN_SCHEMA_VERSION,
    QUARANTINE_TTL_MICROS,
};
use atago_core::epoch_checkpoint::{
    compute_candidate_frontier_us, decide_epoch_seal, EpochFrontierInput, EpochSealDecision,
};
use atago_core::ids::{ActorId, EventId, ItemId};
use atago_core::journal_rows::{extract_journal_rows, JournalRow};
use atago_core::payload::encode_validated_payload;
use atago_core::payload_shape::decode_payload;
use atago_core::pos_m1::{
    encode_sale_payload, encode_sale_reversal_payload, parse_sale_payload,
    parse_sale_reversal_payload, SaleItemLine, SaleJournalIds, SaleReversalSpec, SaleSpec,
};
use atago_projector::checkpoint::{
    build_sealed_checkpoint_v2_incremental, fold_v2_from_epoch_and_tail,
    full_reducers_match_bit_identical, verify_checkpoint_v2_snapshot, FullEpochFoldEvent,
    FullTenantReducer, SealCheckpointParams, SealedEpochCheckpointV2,
};
use atago_projector::error::ProjectorError;
use atago_projector::lww_projector::CatalogCostReducer;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn id_with(tag: u8, n: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0] = tag;
    out[8..16].copy_from_slice(&n.to_be_bytes());
    out
}

fn make_journal_event_payload(
    actor: ActorId,
    event_type: &str,
    reversal_of: Option<EventId>,
    lines: &[(&str, &str, u64, u64)],
) -> Result<(Vec<u8>, Vec<JournalRow>), Box<dyn std::error::Error>> {
    let mut entry_maps = Vec::with_capacity(lines.len());
    let mut eid_buf = Vec::with_capacity(lines.len());
    for (_, _, _, eid_seed) in lines {
        eid_buf.push(id_with(0xe0, *eid_seed));
    }
    for ((acc, dir, amt, _), eid) in lines.iter().zip(eid_buf.iter()) {
        entry_maps.push(vec![
            (KEY_ENTRY_ID, CborValue::Bytes(eid)),
            (KEY_ACCOUNT_CODE, CborValue::Text(acc)),
            (KEY_DIRECTION, CborValue::Text(dir)),
            (KEY_AMOUNT_MINOR, CborValue::Uint(*amt)),
        ]);
    }
    let mut body = vec![
        (KEY_ACTOR_ID, CborValue::Bytes(actor.as_bytes())),
        (KEY_ENTRIES, CborValue::MapList(entry_maps)),
    ];
    if let Some(ref parent) = reversal_of {
        body.push((KEY_REVERSAL_OF, CborValue::Bytes(parent.as_bytes())));
    }
    let body_cbor = encode(&CborValue::Map(body))?;
    let payload = encode_validated_payload(MIN_SCHEMA_VERSION, event_type, &body_cbor, &actor)?;
    let (root, _) = decode_payload(&payload).map_err(|c| format!("decode_payload: {c:?}"))?;
    let rows = extract_journal_rows(&root).map_err(|c| format!("extract_journal_rows: {c:?}"))?;
    Ok((payload, rows))
}

#[test]
fn lww_catalog_and_cost_converge_out_of_order_and_break_ties() -> TestResult {
    let actor = ActorId::from_bytes(id_with(0x11, 1));
    let item = ItemId::from_bytes(id_with(0x22, 1));
    let ev_name_old = EventId::from_bytes(id_with(0xa0, 1));
    let ev_sku_new = EventId::from_bytes(id_with(0xa0, 2));
    let ev_price_low_tie = EventId::from_bytes(id_with(0xa0, 3));
    let ev_price_high_tie = EventId::from_bytes(id_with(0xa0, 9));
    let ev_loss = EventId::from_bytes(id_with(0xa0, 10));

    let p_sku = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: actor,
        item_id: item,
        sku: Some("BERAS-5KG".to_owned()),
        item_name: Some("Beras".to_owned()),
        selling_price_minor: None,
        cost_price_minor: Some(60_000),
        payout_minor: Some(2_000),
        is_active: Some(true),
    })?;
    let p_stale_name = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: actor,
        item_id: item,
        sku: None,
        item_name: Some("Beras Lama".to_owned()),
        selling_price_minor: None,
        cost_price_minor: None,
        payout_minor: None,
        is_active: Some(false),
    })?;
    let p_price_hi = encode_catalog_price_update_payload(&CatalogPriceUpdateSpec {
        actor_id: actor,
        item_id: item,
        selling_price_minor: Some(72_000),
        cost_price_minor: None,
        payout_minor: None,
        is_active: None,
    })?;
    let p_price_lo = encode_catalog_price_update_payload(&CatalogPriceUpdateSpec {
        actor_id: actor,
        item_id: item,
        selling_price_minor: Some(68_000),
        cost_price_minor: None,
        payout_minor: None,
        is_active: None,
    })?;
    let p_loss = encode_catalog_price_update_payload(&CatalogPriceUpdateSpec {
        actor_id: actor,
        item_id: item,
        selling_price_minor: Some(55_000),
        cost_price_minor: None,
        payout_minor: None,
        is_active: None,
    })?;

    let mut reducer = CatalogCostReducer::new();
    reducer.apply_event(2_000, ev_sku_new, &p_sku)?;
    reducer.apply_event(1_000, ev_name_old, &p_stale_name)?;
    reducer.apply_event(3_000, ev_price_high_tie, &p_price_hi)?;
    reducer.apply_event(3_000, ev_price_low_tie, &p_price_lo)?;

    let cat = reducer.catalog().get(&item).ok_or("missing catalog row")?;
    assert_eq!(cat.sku.as_deref(), Some("BERAS-5KG"));
    assert_eq!(cat.item_name.as_deref(), Some("Beras"));
    assert_eq!(cat.selling_price_minor, Some(72_000));
    assert!(cat.is_active);
    assert!(cat.is_active_complete());

    let cost = reducer.costs().get(&item).ok_or("missing cost row")?;
    assert_eq!(cost.cost_price_minor, Some(60_000));
    assert_eq!(cost.selling_price_minor, Some(72_000));
    assert_eq!(cost.margin_minor, Some(12_000));
    assert_eq!(cost.payout_minor, 2_000);

    reducer.apply_event(4_000, ev_loss, &p_loss)?;
    let loss_cost = reducer.costs().get(&item).ok_or("missing loss cost")?;
    assert_eq!(loss_cost.margin_minor, Some(-5_000));
    Ok(())
}

#[test]
fn general_non_pos_reversal_rules_enforced_in_full_reducer() -> TestResult {
    let actor = ActorId::from_bytes(id_with(0x11, 2));
    let parent_id = EventId::from_bytes(id_with(0xb1, 1));
    let rev_id = EventId::from_bytes(id_with(0xb1, 2));
    let dup_rev_id = EventId::from_bytes(id_with(0xb1, 3));
    let rev_of_rev_id = EventId::from_bytes(id_with(0xb1, 4));
    let bad_rev_id = EventId::from_bytes(id_with(0xb1, 5));

    let (p_exp, r_exp) = make_journal_event_payload(
        actor,
        "expense",
        None,
        &[
            ("SUPPLIES", DIRECTION_DEBIT, 25_000, 1),
            ("CASH", DIRECTION_CREDIT, 25_000, 2),
        ],
    )?;
    let (p_rev, r_rev) = make_journal_event_payload(
        actor,
        "expense_reversal",
        Some(parent_id),
        &[
            ("CASH", DIRECTION_DEBIT, 25_000, 3),
            ("SUPPLIES", DIRECTION_CREDIT, 25_000, 4),
        ],
    )?;
    let (p_bad_rev, r_bad_rev) = make_journal_event_payload(
        actor,
        "expense_reversal",
        Some(parent_id),
        &[
            ("SUPPLIES", DIRECTION_DEBIT, 25_000, 5),
            ("CASH", DIRECTION_CREDIT, 25_000, 6),
        ],
    )?;
    let (p_rev_of_rev, r_rev_of_rev) = make_journal_event_payload(
        actor,
        "expense_reversal",
        Some(rev_id),
        &[
            ("SUPPLIES", DIRECTION_DEBIT, 25_000, 7),
            ("CASH", DIRECTION_CREDIT, 25_000, 8),
        ],
    )?;

    let mut reducer = FullTenantReducer::new();
    reducer.apply_event(100, parent_id, &p_exp, &r_exp)?;

    let mut unflipped = reducer.clone();
    assert!(matches!(
        unflipped.apply_event(150, bad_rev_id, &p_bad_rev, &r_bad_rev),
        Err(ProjectorError::JournalEntriesMismatch)
    ));

    reducer.apply_event(200, rev_id, &p_rev, &r_rev)?;
    assert!(matches!(
        reducer.apply_event(250, dup_rev_id, &p_rev, &r_rev),
        Err(ProjectorError::DuplicateReversal)
    ));
    assert!(matches!(
        reducer.apply_event(300, rev_of_rev_id, &p_rev_of_rev, &r_rev_of_rev),
        Err(ProjectorError::InvalidReversalTarget)
    ));
    Ok(())
}

#[test]
fn property_v2_checkpoint_plus_tail_matches_full_fold_across_lww_and_general_reversals(
) -> TestResult {
    let tenant = id_with(0x01, 9);
    let actor = ActorId::from_bytes(id_with(0x11, 9));
    let item = ItemId::from_bytes(id_with(0x55, 9));
    let ev1 = EventId::from_bytes(id_with(0xc1, 1));
    let ev2 = EventId::from_bytes(id_with(0xc1, 2));
    let ev3 = EventId::from_bytes(id_with(0xc1, 3));
    let ev4 = EventId::from_bytes(id_with(0xc1, 4));
    let ev5 = EventId::from_bytes(id_with(0xc1, 5));

    let p1 = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: actor,
        item_id: item,
        sku: Some("GULA-1KG".to_owned()),
        item_name: Some("Gula Pasir".to_owned()),
        selling_price_minor: Some(16_000),
        cost_price_minor: Some(13_500),
        payout_minor: Some(500),
        is_active: Some(true),
    })?;
    let sale_line = SaleItemLine::from_qty_and_price(item, 20_000, 16_000)?;
    let p2 = encode_sale_payload(&SaleSpec {
        actor_id: actor,
        items: vec![sale_line],
        journal_ids: SaleJournalIds {
            debit_cash_entry_id: id_with(0xd1, 1),
            credit_sales_entry_id: id_with(0xd1, 2),
        },
    })?;
    let r2 = parse_sale_payload(&p2)?.entries;
    let (p3, r3) = make_journal_event_payload(
        actor,
        "expense",
        None,
        &[
            ("GAS", DIRECTION_DEBIT, 12_000, 10),
            ("CASH", DIRECTION_CREDIT, 12_000, 11),
        ],
    )?;
    let p4 = encode_sale_reversal_payload(&SaleReversalSpec {
        actor_id: actor,
        parent_event_id: ev2,
        parent_sale_payload: &p2,
        replacement_entry_ids: vec![id_with(0xd2, 1), id_with(0xd2, 2)],
    })?;
    let r4 = parse_sale_reversal_payload(&p4)?.entries;
    let (p5, r5) = make_journal_event_payload(
        actor,
        "expense_reversal",
        Some(ev3),
        &[
            ("CASH", DIRECTION_DEBIT, 12_000, 12),
            ("GAS", DIRECTION_CREDIT, 12_000, 13),
        ],
    )?;

    let full_events = vec![
        FullEpochFoldEvent {
            seq: 1,
            occurred_at_us: 1_000,
            event_id: ev1,
            payload: p1,
            ledger_entries: vec![],
        },
        FullEpochFoldEvent {
            seq: 2,
            occurred_at_us: 2_000,
            event_id: ev2,
            payload: p2,
            ledger_entries: r2,
        },
        FullEpochFoldEvent {
            seq: 3,
            occurred_at_us: 3_000,
            event_id: ev3,
            payload: p3,
            ledger_entries: r3,
        },
        FullEpochFoldEvent {
            seq: 4,
            occurred_at_us: 4_000,
            event_id: ev4,
            payload: p4,
            ledger_entries: r4,
        },
        FullEpochFoldEvent {
            seq: 5,
            occurred_at_us: 5_000,
            event_id: ev5,
            payload: p5,
            ledger_entries: r5,
        },
    ];

    let now_us = 20_000_000_000_000_i64;
    let cand = compute_candidate_frontier_us(EpochFrontierInput {
        now_us,
        offline_window_us: QUARANTINE_TTL_MICROS,
        min_pending_occurred_at_us: None,
        min_releasable_quarantine_occurred_at_us: None,
    });
    let EpochSealDecision::Seal {
        frontier_us,
        last_server_seq,
    } = decide_epoch_seal(None, cand, 3)
    else {
        return Err("expected seal decision".into());
    };
    let delta = full_events.get(0..3).ok_or("missing delta")?;
    let tail = full_events.get(3..).ok_or("missing tail")?;
    let cp_v2: SealedEpochCheckpointV2 = build_sealed_checkpoint_v2_incremental(
        &SealCheckpointParams {
            tenant_id: tenant,
            epoch_seq: 1,
            frontier_us,
            offline_window_us: QUARANTINE_TTL_MICROS,
            target_last_server_seq: last_server_seq,
            sealed_at_us: now_us,
        },
        None,
        delta,
    )?;
    verify_checkpoint_v2_snapshot(&cp_v2)?;

    let full_fold = fold_v2_from_epoch_and_tail(None, &full_events)?;
    let epoch_plus_tail = fold_v2_from_epoch_and_tail(Some(&cp_v2), tail)?;
    assert!(full_reducers_match_bit_identical(
        &full_fold,
        &epoch_plus_tail
    ));

    let mut tampered = cp_v2;
    if let Some(first_cost) = tampered.cost_entries.get_mut(0) {
        first_cost.margin_minor = Some(999_999);
    }
    assert!(matches!(
        verify_checkpoint_v2_snapshot(&tampered),
        Err(ProjectorError::CheckpointIntegrityViolation { .. })
    ));
    Ok(())
}

fn quick_sku_payload(
    actor: ActorId,
    item: ItemId,
    name: &str,
    price: i64,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use atago_core::quick_sku_create::{
        encode_quick_sku_create_payload, format_quick_sku_code, QuickSkuCreateSpec,
    };
    Ok(encode_quick_sku_create_payload(&QuickSkuCreateSpec {
        actor_id: actor,
        item_id: item,
        sku: format_quick_sku_code(&item),
        item_name: name.to_owned(),
        selling_price_minor: price,
    })?)
}

#[test]
fn quick_sku_create_is_create_only_and_v2_checkpoint_matches_full_fold() -> TestResult {
    let tenant = id_with(0x01, 7);
    let actor = ActorId::from_bytes(id_with(0x11, 7));
    let item = ItemId::from_bytes(id_with(0x22, 7));
    let ev1 = EventId::from_bytes(id_with(0xa1, 1));
    let ev2 = EventId::from_bytes(id_with(0xa1, 2));
    let ev3 = EventId::from_bytes(id_with(0xa1, 3));

    let p1 = quick_sku_payload(actor, item, "Teh Botol", 5_000)?;
    let p2_dup = quick_sku_payload(actor, item, "Nama Baru Harus Diabaikan", 9_999)?;
    let p3_merge = encode_catalog_item_upsert_payload(&CatalogItemUpsertSpec {
        actor_id: actor,
        item_id: item,
        sku: None,
        item_name: None,
        selling_price_minor: None,
        cost_price_minor: None,
        payout_minor: None,
        is_active: Some(false),
    })?;

    let mut lww = CatalogCostReducer::default();
    lww.apply_event(1_000, ev1, &p1)?;
    lww.apply_event(2_000, ev2, &p2_dup)?;
    let cat = lww.catalog().get(&item).ok_or("missing catalog row")?;
    assert_eq!(cat.item_name.as_deref(), Some("Teh Botol"));
    assert_eq!(cat.selling_price_minor, Some(5_000));
    assert!(cat.is_active);
    let cost = lww.costs().get(&item).ok_or("missing cost row")?;
    assert_eq!(cost.cost_price_minor, None);
    assert_eq!(cost.selling_price_minor, Some(5_000));
    assert_eq!(cost.margin_minor, None);
    assert_eq!(cost.payout_minor, 0);

    let events = vec![
        FullEpochFoldEvent {
            seq: 1,
            occurred_at_us: 1_000,
            event_id: ev1,
            payload: p1,
            ledger_entries: Vec::new(),
        },
        FullEpochFoldEvent {
            seq: 2,
            occurred_at_us: 2_000,
            event_id: ev2,
            payload: p2_dup,
            ledger_entries: Vec::new(),
        },
        FullEpochFoldEvent {
            seq: 3,
            occurred_at_us: 3_000,
            event_id: ev3,
            payload: p3_merge,
            ledger_entries: Vec::new(),
        },
    ];
    let now_us = 20_000_000_000_000_i64;
    let delta = events.get(0..2).ok_or("missing delta")?;
    let tail = events.get(2..).ok_or("missing tail")?;
    let cp_v2 = build_sealed_checkpoint_v2_incremental(
        &SealCheckpointParams {
            tenant_id: tenant,
            epoch_seq: 1,
            frontier_us: 2_500,
            offline_window_us: QUARANTINE_TTL_MICROS,
            target_last_server_seq: 2,
            sealed_at_us: now_us,
        },
        None,
        delta,
    )?;
    verify_checkpoint_v2_snapshot(&cp_v2)?;
    let full = fold_v2_from_epoch_and_tail(None, &events)?;
    let from_cp = fold_v2_from_epoch_and_tail(Some(&cp_v2), tail)?;
    assert!(full_reducers_match_bit_identical(&full, &from_cp));
    assert!(
        !full
            .lww
            .catalog()
            .get(&item)
            .ok_or("missing merged item")?
            .is_active
    );
    Ok(())
}
