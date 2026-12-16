//! Live PostgreSQL 18 E2E integration tests for Fase 12B-4 delta-2:
//! migrations `0052` + `0053`, 6 PPOB HTTPS TLS 1.3 routes, `MockSimPpobBiller`,
//! `GATEWAY_SETTLER` -> `sync_inbox` -> `atago_admit::process_batch`, Below-Cost Guard Zero-HPP,
//! `target_hash` verification, non-empty SN enforcement, `DRAINING_ONLY`, and Report 1 `needs_review`.

#![forbid(unsafe_code)]

mod support;

use std::sync::Arc;

use atago_core::cbor::CborValue;
use atago_server::http_transport::{
    ROUTE_LANE_B_DP_SETTLER_CONFIGURE, ROUTE_LANE_B_PPOB_PROFILE_UPSERT,
    ROUTE_LANE_B_PPOB_SKU_MAP_UPSERT, ROUTE_OWNER_REPORT_INCOME_STATEMENT, ROUTE_PPOB_EXECUTE,
    ROUTE_PPOB_INQUIRY, ROUTE_PPOB_STATUS,
};
use atago_server::payment_gateway_types::ServerRuntimeProfile;
use atago_server::ppob_biller_mock::{MockPpobWebhookInput, MockSimPpobBiller};
use atago_server::ppob_biller_types::PpobBillerStatus;
use atago_server::wire_cbor::WIRE_SCHEMA_V1;
use axum::http::StatusCode;
use support::{
    admin_client, build_app, cbor_prepaid_exec, cbor_profile, cbor_sku, hex_bytes, id, make_cbor,
    make_rt, map_text, map_uint, post_cbor, post_wh, run_real_admit_batch, seed_fixture,
    TestResult, WEBHOOK_SECRET,
};

#[test]
#[ignore]
fn ppob_server_full_postpaid_lifecycle_reaches_admit_ledger() -> TestResult {
    let rt = make_rt()?;
    let mut admin = admin_client()?;
    let fix = seed_fixture(&mut admin, 0xE1)?;
    let mock = Arc::new(MockSimPpobBiller::new(
        ServerRuntimeProfile::TestSimulation,
        WEBHOOK_SECRET,
    )?);
    mock.seed_postpaid_bill("PLN_POST_V", "530012345678", 125_000, 124_500);
    let app = build_app(&fix, Arc::clone(&mock))?;
    let (profile_id, intent_id, sale_ev_id) = (
        id(0x70, 0xE1, 0, 1),
        id(0x71, 0xE1, 0, 1),
        id(0x72, 0xE1, 0, 1),
    );

    let bad_p = cbor_profile(
        &profile_id,
        &fix.loc_id,
        "TENANT_OWNED_CREDENTIALS",
        "sub_d1",
        "ACTIVE",
    )?;
    assert_eq!(
        post_cbor(
            &rt,
            &app,
            ROUTE_LANE_B_PPOB_PROFILE_UPSERT,
            fix.tid,
            fix.pos_dev,
            fix.owner_sess,
            bad_p
        )?
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    let ok_p = cbor_profile(
        &profile_id,
        &fix.loc_id,
        "PLATFORM_SUB_ACCOUNT",
        "sub_d1",
        "ACTIVE",
    )?;
    assert_eq!(
        post_cbor(
            &rt,
            &app,
            ROUTE_LANE_B_PPOB_PROFILE_UPSERT,
            fix.tid,
            fix.pos_dev,
            fix.owner_sess,
            ok_p
        )?
        .0,
        StatusCode::OK
    );

    let sku = cbor_sku("PLN_POST", "POSTPAID", "PLN_POST_V", 124_500, None, 2_500)?;
    assert_eq!(
        post_cbor(
            &rt,
            &app,
            ROUTE_LANE_B_PPOB_SKU_MAP_UPSERT,
            fix.tid,
            fix.pos_dev,
            fix.owner_sess,
            sku
        )?
        .0,
        StatusCode::OK
    );

    let settler_req = make_cbor(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("device_id", CborValue::Bytes(&fix.settler_dev)),
        ("actor_id", CborValue::Bytes(&fix.settler_actor)),
        ("status", CborValue::Text("ACTIVE")),
    ])?;
    assert_eq!(
        post_cbor(
            &rt,
            &app,
            ROUTE_LANE_B_DP_SETTLER_CONFIGURE,
            fix.tid,
            fix.pos_dev,
            fix.owner_sess,
            settler_req
        )?
        .0,
        StatusCode::OK
    );

    let inq_req = make_cbor(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("intent_id", CborValue::Bytes(&intent_id)),
        ("profile_id", CborValue::Bytes(&profile_id)),
        ("location_id", CborValue::Bytes(&fix.loc_id)),
        ("product_code", CborValue::Text("PLN_POST")),
        ("raw_customer_target", CborValue::Text("530012345678")),
    ])?;
    let (st, inq_body) = post_cbor(
        &rt,
        &app,
        ROUTE_PPOB_INQUIRY,
        fix.tid,
        fix.pos_dev,
        fix.pos_sess,
        inq_req,
    )?;
    assert_eq!(st, StatusCode::OK);
    let ext_ref = map_text(&inq_body, "external_ref").ok_or("missing external_ref")?;
    assert_eq!(map_uint(&inq_body, "sell_price_minor"), Some(127_500));

    // Guardrail #1 (0053): POSTPAID execute with mismatched target_hash fails closed!
    let bad_exec = make_cbor(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("intent_id", CborValue::Bytes(&intent_id)),
        ("product_kind", CborValue::Text("POSTPAID")),
        ("raw_customer_target", CborValue::Text("530099999999")),
    ])?;
    let (st, err_body) = post_cbor(
        &rt,
        &app,
        ROUTE_PPOB_EXECUTE,
        fix.tid,
        fix.pos_dev,
        fix.pos_sess,
        bad_exec,
    )?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        map_text(&err_body, "error_code").as_deref(),
        Some("PPOB_TARGET_HASH_MISMATCH")
    );

    let ok_exec = make_cbor(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("intent_id", CborValue::Bytes(&intent_id)),
        ("product_kind", CborValue::Text("POSTPAID")),
        ("raw_customer_target", CborValue::Text("530012345678")),
    ])?;
    let (st, exec_body) = post_cbor(
        &rt,
        &app,
        ROUTE_PPOB_EXECUTE,
        fix.tid,
        fix.pos_dev,
        fix.pos_sess,
        ok_exec,
    )?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        map_text(&exec_body, "biller_status").as_deref(),
        Some("PENDING")
    );

    // Guardrail #2: Webhook SUCCESS without serial_or_token fails closed!
    let now_us: i64 = admin
        .query_one(
            "SELECT floor(extract(epoch FROM clock_timestamp()) * 1000000)::bigint",
            &[],
        )?
        .get(0);
    let no_sn_wh = mock.build_signed_webhook(
        &MockPpobWebhookInput {
            provider_sub_agent_id: "sub_d1".to_owned(),
            external_ref: ext_ref.clone(),
            delivery_key: "wh-d1-nosn".to_owned(),
            status: PpobBillerStatus::Success,
            biller_cost_minor: Some(124_500),
            serial_or_token: None,
            observed_at_us: now_us,
        },
        now_us,
    )?;
    assert_eq!(
        post_wh(&rt, &app, &no_sn_wh.headers, no_sn_wh.raw_body)?.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // Valid webhook before ppob_sale -> 200 HELD (PENDING_SALE).
    let wh = mock.build_signed_webhook(
        &MockPpobWebhookInput {
            provider_sub_agent_id: "sub_d1".to_owned(),
            external_ref: ext_ref.clone(),
            delivery_key: "wh-d1-01".to_owned(),
            status: PpobBillerStatus::Success,
            biller_cost_minor: Some(124_500),
            serial_or_token: Some("SN-PLN-998877".to_owned()),
            observed_at_us: now_us,
        },
        now_us,
    )?;
    let (st, wh_body) = post_wh(&rt, &app, &wh.headers, wh.raw_body)?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        map_text(&wh_body, "delivery_status").as_deref(),
        Some("HELD")
    );
    assert_eq!(
        map_text(&wh_body, "hold_reason").as_deref(),
        Some("PENDING_SALE")
    );

    // Project ppob_sale, mark biller SUCCESS, Active Pull -> GATEWAY_SETTLER -> real admit()!
    admin.execute("INSERT INTO atago.ppob_transactions (tenant_id, event_id, intent_id, location_id, product_code, product_kind, sell_price_minor, biller_status, occurred_at_us, needs_review) VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, 'PLN_POST', 'POSTPAID', 127500, 'PENDING', $5, false)", &[&hex_bytes(&fix.tid), &hex_bytes(&sale_ev_id), &hex_bytes(&intent_id), &hex_bytes(&fix.loc_id), &now_us])?;
    mock.simulate_mark_success("sub_d1", &ext_ref, 124_500, "SN-PLN-998877", now_us + 1000)?;
    let st_req = make_cbor(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("intent_id", CborValue::Bytes(&intent_id)),
    ])?;
    let (st, st_body) = post_cbor(
        &rt,
        &app,
        ROUTE_PPOB_STATUS,
        fix.tid,
        fix.pos_dev,
        fix.pos_sess,
        st_req,
    )?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        map_text(&st_body, "biller_status").as_deref(),
        Some("SUCCESS")
    );
    assert_eq!(
        map_text(&st_body, "serial_or_token").as_deref(),
        Some("SN-PLN-998877")
    );

    assert_eq!(run_real_admit_batch(&fix, now_us + 2_000_000)?, 1);
    let ledger_count: i64 = admin
        .query_one(
            "SELECT count(*) FROM atago.append_only_ledger WHERE tenant_id = $1::text::uuid",
            &[&hex_bytes(&fix.tid)],
        )?
        .get(0);
    assert_eq!(ledger_count, 1);
    let cost_rows: i64 = admin.query_one("SELECT count(*) FROM atago.ledger_entries WHERE tenant_id = $1::text::uuid AND account_code = 'PPOB_BILLER_COST' AND amount_minor = 124500", &[&hex_bytes(&fix.tid)])?.get(0);
    assert_eq!(cost_rows, 1);
    Ok(())
}

#[test]
#[ignore]
fn ppob_below_cost_guard_draining_only_and_income_report_needs_review() -> TestResult {
    let rt = make_rt()?;
    let mut admin = admin_client()?;
    let fix = seed_fixture(&mut admin, 0xE2)?;
    let mock = Arc::new(MockSimPpobBiller::new(
        ServerRuntimeProfile::TestSimulation,
        WEBHOOK_SECRET,
    )?);
    let app = build_app(&fix, Arc::clone(&mock))?;
    let profile_id = id(0x70, 0xE2, 0, 1);

    let prof = cbor_profile(
        &profile_id,
        &fix.loc_id,
        "PLATFORM_SUB_ACCOUNT",
        "sub_d2",
        "ACTIVE",
    )?;
    assert_eq!(
        post_cbor(
            &rt,
            &app,
            ROUTE_LANE_B_PPOB_PROFILE_UPSERT,
            fix.tid,
            fix.pos_dev,
            fix.owner_sess,
            prof
        )?
        .0,
        StatusCode::OK
    );

    let low_sku = cbor_sku("PULSA_LOW", "PREPAID", "V_LOW", 15_000, Some(12_000), 1_000)?;
    assert_eq!(
        post_cbor(
            &rt,
            &app,
            ROUTE_LANE_B_PPOB_SKU_MAP_UPSERT,
            fix.tid,
            fix.pos_dev,
            fix.owner_sess,
            low_sku
        )?
        .0,
        StatusCode::OK
    );

    let low_exec = cbor_prepaid_exec(&id(0x71, 0xE2, 0, 1), &profile_id, &fix.loc_id, "PULSA_LOW")?;
    let (st, err_body) = post_cbor(
        &rt,
        &app,
        ROUTE_PPOB_EXECUTE,
        fix.tid,
        fix.pos_dev,
        fix.pos_sess,
        low_exec,
    )?;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        map_text(&err_body, "error_code").as_deref(),
        Some("PPOB_BELOW_COST_BLOCKED")
    );
    let msg = map_text(&err_body, "message").unwrap_or_default();
    assert!(!msg.contains("15000") && !msg.to_lowercase().contains("hpp"));

    let ok_sku = cbor_sku("PULSA_OK", "PREPAID", "V_OK", 10_500, Some(12_000), 1_000)?;
    assert_eq!(
        post_cbor(
            &rt,
            &app,
            ROUTE_LANE_B_PPOB_SKU_MAP_UPSERT,
            fix.tid,
            fix.pos_dev,
            fix.owner_sess,
            ok_sku
        )?
        .0,
        StatusCode::OK
    );

    let ok_intent = id(0x71, 0xE2, 0, 2);
    let ok_exec = cbor_prepaid_exec(&ok_intent, &profile_id, &fix.loc_id, "PULSA_OK")?;
    assert_eq!(
        post_cbor(
            &rt,
            &app,
            ROUTE_PPOB_EXECUTE,
            fix.tid,
            fix.pos_dev,
            fix.pos_sess,
            ok_exec
        )?
        .0,
        StatusCode::OK
    );

    let drain = cbor_profile(
        &profile_id,
        &fix.loc_id,
        "PLATFORM_SUB_ACCOUNT",
        "sub_d2",
        "DRAINING_ONLY",
    )?;
    assert_eq!(
        post_cbor(
            &rt,
            &app,
            ROUTE_LANE_B_PPOB_PROFILE_UPSERT,
            fix.tid,
            fix.pos_dev,
            fix.owner_sess,
            drain
        )?
        .0,
        StatusCode::OK
    );

    let blk_exec = cbor_prepaid_exec(&id(0x71, 0xE2, 0, 3), &profile_id, &fix.loc_id, "PULSA_OK")?;
    assert_eq!(
        post_cbor(
            &rt,
            &app,
            ROUTE_PPOB_EXECUTE,
            fix.tid,
            fix.pos_dev,
            fix.pos_sess,
            blk_exec
        )?
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    let st_req = make_cbor(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("intent_id", CborValue::Bytes(&ok_intent)),
    ])?;
    assert_eq!(
        post_cbor(
            &rt,
            &app,
            ROUTE_PPOB_STATUS,
            fix.tid,
            fix.pos_dev,
            fix.pos_sess,
            st_req
        )?
        .0,
        StatusCode::OK
    );

    // Report 1 (Income Statement) counts ppob_transactions.needs_review = true!
    let ts_2026_06_15: i64 = 1_781_481_600_000_000;
    admin.execute("INSERT INTO atago.ppob_transactions (tenant_id, event_id, intent_id, location_id, product_code, product_kind, sell_price_minor, biller_status, occurred_at_us, needs_review) VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, 'PULSA_OK', 'PREPAID', 12000, 'PENDING', $5, true)", &[&hex_bytes(&fix.tid), &hex_bytes(&id(0x73, 0xE2, 0, 1)), &hex_bytes(&ok_intent), &hex_bytes(&fix.loc_id), &ts_2026_06_15])?;
    let rep_req = make_cbor(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("from_date_utc", CborValue::Text("2026-06-01")),
        ("to_date_utc", CborValue::Text("2026-06-30")),
    ])?;
    let (st, rep_body) = post_cbor(
        &rt,
        &app,
        ROUTE_OWNER_REPORT_INCOME_STATEMENT,
        fix.tid,
        fix.pos_dev,
        fix.owner_sess,
        rep_req,
    )?;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(map_uint(&rep_body, "needs_review_count"), Some(1));
    Ok(())
}
