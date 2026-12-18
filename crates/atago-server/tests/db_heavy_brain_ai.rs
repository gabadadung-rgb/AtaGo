//! Live PostgreSQL 18 E2E integration tests for Fase 13B-gamma (migration `0054`, ADR-0173):
//! RBAC Owner-only, opt-in default OFF, token cap fail-closed, dedup cache hit vs miss,
//! anti cross-tenant probing, TTL expiry + `ON CONFLICT DO UPDATE` (anti-23505), & daily quota.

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

use std::sync::Arc;

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::UUID_LEN;
use atago_server::heavy_brain_mock::{MockSimVlm, MOCK_SIM_VLM_PROVIDER_CODE};
use atago_server::heavy_brain_port::HeavyBrainAdapterRegistry;
use atago_server::heavy_brain_types::{AiBoundedCropInput, AiRawLineInput, AI_WIRE_SCHEMA_V1};
use atago_server::heavy_brain_wire::compute_ai_request_blake3;
use atago_server::http_transport::{
    build_jalur_a_router, ServerAppState, HEADER_DEVICE_ID, HEADER_TENANT_ID, MEDIA_TYPE_CBOR,
    ROUTE_LANE_B_AI_EXTRACT_LINES, ROUTE_LANE_B_AI_POLICY_UPSERT, ROUTE_LANE_B_AI_USAGE_STATUS,
};
use atago_server::payment_gateway_types::ServerRuntimeProfile;
use atago_server::tls_server::{
    DbSslMode, PostgresApiConnector, PostgresAuthConnector, ServerDbConfig,
};
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use postgres::{Client, NoTls};
use tower::ServiceExt;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct AiTenantFixture {
    tid: [u8; UUID_LEN],
    dev_id: [u8; UUID_LEN],
    owner_sess_id: [u8; UUID_LEN],
    cashier_sess_id: [u8; UUID_LEN],
}

fn id(kind: u8, tag: u8, n: u8) -> [u8; UUID_LEN] {
    let mut b = [tag; UUID_LEN];
    b[0] = kind;
    b[15] = n;
    b
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn admin_client() -> Result<Client, Box<dyn std::error::Error>> {
    Ok(Client::connect(
        &std::env::var("ATAGO_TEST_DATABASE_URL")?,
        NoTls,
    )?)
}

fn db_config_from_env(user: &str) -> Result<ServerDbConfig, Box<dyn std::error::Error>> {
    let url = std::env::var("ATAGO_TEST_DATABASE_URL")?;
    let mut host = String::new();
    let mut port = 5432u16;
    let mut dbname = String::new();
    for part in url.split_whitespace() {
        if let Some(v) = part.strip_prefix("host=") {
            host = v.to_owned();
        } else if let Some(v) = part.strip_prefix("port=") {
            port = v.parse()?;
        } else if let Some(v) = part.strip_prefix("dbname=") {
            dbname = v.to_owned();
        }
    }
    Ok(ServerDbConfig {
        host,
        port,
        dbname,
        user: user.to_owned(),
        password_file: None,
        ssl_mode: DbSslMode::Disable,
        ssl_root_cert: None,
    })
}

fn seed_ai_tenant(
    admin: &mut Client,
    tag: u8,
) -> Result<AiTenantFixture, Box<dyn std::error::Error>> {
    let tid = id(0xA1, tag, 1);
    let dev_id = id(0xA2, tag, 1);
    let owner_actor_id = id(0xA3, tag, 1);
    let cashier_actor_id = id(0xA3, tag, 2);
    let owner_sess_id = id(0xA4, tag, 1);
    let cashier_sess_id = id(0xA4, tag, 2);

    admin.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES ($1::text::uuid, $2) ON CONFLICT DO NOTHING",
        &[&hex_bytes(&tid), &format!("ai-e2e-{tag}")],
    )?;
    let dummy_mldsa = vec![tag; 1952];
    admin.execute(
        "INSERT INTO atago.tenant_devices \
         (tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at) \
         VALUES ($1::text::uuid, $2::text::uuid, $3, $4, 'ACTIVE', now() + interval '30 days') \
         ON CONFLICT DO NOTHING",
        &[
            &hex_bytes(&tid),
            &hex_bytes(&dev_id),
            &vec![tag; 32],
            &dummy_mldsa,
        ],
    )?;
    for (aid, role, seed) in [
        (owner_actor_id, "OWNER", tag.wrapping_add(1)),
        (cashier_actor_id, "CASHIER", tag.wrapping_add(2)),
    ] {
        admin.execute(
            "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status, role_name) \
             VALUES ($1::text::uuid, $2::text::uuid, $3, 'ACTIVE', $4) ON CONFLICT DO NOTHING",
            &[&hex_bytes(&tid), &hex_bytes(&aid), &vec![seed; 32], &role],
        )?;
    }
    for (sid, aid, role) in [
        (owner_sess_id, owner_actor_id, "OWNER"),
        (cashier_sess_id, cashier_actor_id, "CASHIER"),
    ] {
        admin.execute(
            "INSERT INTO atago.sessions \
             (session_id, tenant_id, device_id, actor_id, role_name, expires_at, revoked_at) \
             VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5, now() + interval '1 hour', NULL) \
             ON CONFLICT DO NOTHING",
            &[
                &hex_bytes(&sid),
                &hex_bytes(&tid),
                &hex_bytes(&dev_id),
                &hex_bytes(&aid),
                &role,
            ],
        )?;
    }
    Ok(AiTenantFixture {
        tid,
        dev_id,
        owner_sess_id,
        cashier_sess_id,
    })
}

fn build_ai_e2e_router() -> Result<Router, Box<dyn std::error::Error>> {
    let api = Arc::new(PostgresApiConnector::from_config(db_config_from_env(
        "atago_api_user",
    )?)?);
    let auth = Arc::new(PostgresAuthConnector::from_config(db_config_from_env(
        "atago_auth_user",
    )?)?);
    let mock = Arc::new(MockSimVlm::new(ServerRuntimeProfile::TestSimulation)?);
    let mut reg = HeavyBrainAdapterRegistry::new(ServerRuntimeProfile::TestSimulation);
    reg.register(mock)?;
    let state = ServerAppState::new(api)
        .with_tls_enabled(true)
        .with_auth_connector(auth)
        .with_heavy_brain_registry(Arc::new(reg));
    Ok(build_jalur_a_router(state))
}

fn post_cbor(
    rt: &tokio::runtime::Runtime,
    app: &Router,
    uri: &str,
    tid: &[u8; UUID_LEN],
    dev: &[u8; UUID_LEN],
    sess: &[u8; UUID_LEN],
    body: Vec<u8>,
) -> Result<(StatusCode, Vec<u8>), Box<dyn std::error::Error>> {
    rt.block_on(async {
        let req = Request::builder()
            .method("POST")
            .uri(uri)
            .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
            .header(AUTHORIZATION, format!("Bearer {}", hex_bytes(sess)))
            .header(HEADER_TENANT_ID, hex_bytes(tid))
            .header(HEADER_DEVICE_ID, hex_bytes(dev))
            .body(Body::from(body))?;
        let resp = app.clone().oneshot(req).await?;
        let status = resp.status();
        let bytes = resp.into_body().collect().await?.to_bytes().to_vec();
        Ok((status, bytes))
    })
}

fn sort_cbor<'a>(mut entries: Vec<(&'a str, CborValue<'a>)>) -> Vec<(&'a str, CborValue<'a>)> {
    entries.sort_by(|(a, _), (b, _)| {
        a.len()
            .cmp(&b.len())
            .then_with(|| a.as_bytes().cmp(b.as_bytes()))
    });
    entries
}

fn encode_policy_req(
    enabled: bool,
    quota: u64,
    max_tokens: u64,
    ttl_secs: u64,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(encode(&CborValue::Map(sort_cbor(vec![
        ("schema", CborValue::Uint(AI_WIRE_SCHEMA_V1)),
        ("enabled", CborValue::Uint(u64::from(enabled))),
        ("provider_code", CborValue::Text(MOCK_SIM_VLM_PROVIDER_CODE)),
        ("daily_request_quota", CborValue::Uint(quota)),
        ("max_output_tokens", CborValue::Uint(max_tokens)),
        ("dedup_ttl_secs", CborValue::Uint(ttl_secs)),
    ])))?)
}

fn encode_extract_req(
    lines: &[AiRawLineInput],
    crops: &[AiBoundedCropInput],
) -> Result<([u8; 32], Vec<u8>), Box<dyn std::error::Error>> {
    let digest = compute_ai_request_blake3(lines, crops);
    let line_maps: Vec<Vec<(&str, CborValue<'_>)>> = lines
        .iter()
        .map(|l| {
            sort_cbor(vec![
                ("row_index", CborValue::Uint(u64::from(l.row_index))),
                ("item_text", CborValue::Text(&l.item_text)),
                ("qty_text", CborValue::Text(&l.qty_text)),
                ("uom_text", CborValue::Text(&l.uom_text)),
                ("price_text", CborValue::Text(&l.price_text)),
            ])
        })
        .collect();
    let crop_maps: Vec<Vec<(&str, CborValue<'_>)>> = crops
        .iter()
        .map(|c| {
            sort_cbor(vec![
                ("hole_id", CborValue::Uint(u64::from(c.hole_id))),
                ("x", CborValue::Uint(u64::from(c.x))),
                ("y", CborValue::Uint(u64::from(c.y))),
                ("w", CborValue::Uint(u64::from(c.w))),
                ("h", CborValue::Uint(u64::from(c.h))),
                ("luma_bytes", CborValue::Bytes(&c.luma_bytes)),
            ])
        })
        .collect();
    let lines_val = if line_maps.is_empty() {
        CborValue::TextList(Vec::new())
    } else {
        CborValue::MapList(line_maps)
    };
    let crops_val = if crop_maps.is_empty() {
        CborValue::TextList(Vec::new())
    } else {
        CborValue::MapList(crop_maps)
    };
    let wire = encode(&CborValue::Map(sort_cbor(vec![
        ("schema", CborValue::Uint(AI_WIRE_SCHEMA_V1)),
        ("request_blake3", CborValue::Bytes(&digest)),
        ("lines", lines_val),
        ("crops", crops_val),
    ])))?;
    Ok((digest, wire))
}

fn cbor_uint_field(raw: &[u8], key: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let CborValue::Map(entries) = decode_deterministic(raw)? else {
        return Err("expected CBOR map".into());
    };
    for (k, v) in entries {
        if k == key {
            if let CborValue::Uint(n) = v {
                return Ok(n);
            }
        }
    }
    Err(format!("missing uint key {key}").into())
}

fn body_contains_ascii(raw: &[u8], needle: &str) -> bool {
    raw.windows(needle.len()).any(|w| w == needle.as_bytes())
}

fn make_raw_lines(count: u16, prefix: &str) -> Vec<AiRawLineInput> {
    (0..count)
        .map(|i| AiRawLineInput {
            row_index: i,
            item_text: format!("{prefix} Item {i}"),
            qty_text: "2".to_owned(),
            uom_text: "pcs".to_owned(),
            price_text: "5000".to_owned(),
        })
        .collect()
}

#[test]
#[ignore = "requires live PostgreSQL 18 via scripts/test_db_worker.sh"]
fn ai_e2e_opt_in_rbac_dedup_ttl_quota_token_cap_and_cross_tenant_isolation() -> TestResult {
    let mut admin = admin_client()?;
    let t1 = seed_ai_tenant(&mut admin, 0x71)?;
    let t2 = seed_ai_tenant(&mut admin, 0x72)?;
    let app = build_ai_e2e_router()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    let usage_body = encode(&CborValue::Map(vec![(
        "schema",
        CborValue::Uint(AI_WIRE_SCHEMA_V1),
    )]))?;

    // 1. Cashier session rejected on all /v1/b/ai/* routes.
    let (st_c, _) = post_cbor(
        &rt,
        &app,
        ROUTE_LANE_B_AI_USAGE_STATUS,
        &t1.tid,
        &t1.dev_id,
        &t1.cashier_sess_id,
        usage_body.clone(),
    )?;
    assert_ne!(st_c, StatusCode::OK);

    // 2. Opt-in default OFF rejects extract-lines fail-closed.
    let two_lines = make_raw_lines(2, "Sembako");
    let crops = vec![AiBoundedCropInput {
        hole_id: 1,
        x: 100,
        y: 200,
        w: 600,
        h: 300,
        luma_bytes: vec![0x42; 64],
    }];
    let (_hash_shared, wire_shared) = encode_extract_req(&two_lines, &crops)?;
    let (st_off, body_off) = post_cbor(
        &rt,
        &app,
        ROUTE_LANE_B_AI_EXTRACT_LINES,
        &t1.tid,
        &t1.dev_id,
        &t1.owner_sess_id,
        wire_shared.clone(),
    )?;
    assert_eq!(st_off, StatusCode::FORBIDDEN);
    assert!(body_contains_ascii(&body_off, "AI_OPT_IN_DISABLED"));

    // 3. Enable T1 opt-in with tight max_output_tokens = 64 -> 4 lines (96 tokens) rejected.
    let (st_pol1, _) = post_cbor(
        &rt,
        &app,
        ROUTE_LANE_B_AI_POLICY_UPSERT,
        &t1.tid,
        &t1.dev_id,
        &t1.owner_sess_id,
        encode_policy_req(true, 3, 64, 3600)?,
    )?;
    assert_eq!(st_pol1, StatusCode::OK);
    let (_, wire_four) = encode_extract_req(&make_raw_lines(4, "TokenCap"), &[])?;
    let (st_tok, body_tok) = post_cbor(
        &rt,
        &app,
        ROUTE_LANE_B_AI_EXTRACT_LINES,
        &t1.tid,
        &t1.dev_id,
        &t1.owner_sess_id,
        wire_four,
    )?;
    assert_eq!(st_tok, StatusCode::BAD_REQUEST);
    assert!(body_contains_ascii(
        &body_tok,
        "AI_OUTPUT_TOKEN_BUDGET_EXCEEDED"
    ));

    // 4. Raise T1 max_output_tokens to 512 -> miss (requests_used=2) then hit (requests_used stays 2).
    let (st_pol2, _) = post_cbor(
        &rt,
        &app,
        ROUTE_LANE_B_AI_POLICY_UPSERT,
        &t1.tid,
        &t1.dev_id,
        &t1.owner_sess_id,
        encode_policy_req(true, 3, 512, 3600)?,
    )?;
    assert_eq!(st_pol2, StatusCode::OK);

    let (st_m1, body_m1) = post_cbor(
        &rt,
        &app,
        ROUTE_LANE_B_AI_EXTRACT_LINES,
        &t1.tid,
        &t1.dev_id,
        &t1.owner_sess_id,
        wire_shared.clone(),
    )?;
    assert_eq!(st_m1, StatusCode::OK);
    assert_eq!(cbor_uint_field(&body_m1, "cache_hit")?, 0);
    assert_eq!(cbor_uint_field(&body_m1, "requests_used")?, 2);

    let (st_h1, body_h1) = post_cbor(
        &rt,
        &app,
        ROUTE_LANE_B_AI_EXTRACT_LINES,
        &t1.tid,
        &t1.dev_id,
        &t1.owner_sess_id,
        wire_shared.clone(),
    )?;
    assert_eq!(st_h1, StatusCode::OK);
    assert_eq!(cbor_uint_field(&body_h1, "cache_hit")?, 1);
    assert_eq!(cbor_uint_field(&body_h1, "requests_used")?, 2);

    // 5. Cross-tenant probing check: T2 sends the EXACT same request_blake3 -> MUST be cache miss!
    let (st_t2p, _) = post_cbor(
        &rt,
        &app,
        ROUTE_LANE_B_AI_POLICY_UPSERT,
        &t2.tid,
        &t2.dev_id,
        &t2.owner_sess_id,
        encode_policy_req(true, 2, 512, 3600)?,
    )?;
    assert_eq!(st_t2p, StatusCode::OK);
    let (st_t2m, body_t2m) = post_cbor(
        &rt,
        &app,
        ROUTE_LANE_B_AI_EXTRACT_LINES,
        &t2.tid,
        &t2.dev_id,
        &t2.owner_sess_id,
        wire_shared.clone(),
    )?;
    assert_eq!(st_t2m, StatusCode::OK);
    assert_eq!(cbor_uint_field(&body_t2m, "cache_hit")?, 0);
    assert_eq!(cbor_uint_field(&body_t2m, "requests_used")?, 1);

    // 6. Expire T1 dedup cache -> miss again & ON CONFLICT DO UPDATE succeeds cleanly (anti-23505).
    admin.execute(
        "UPDATE atago.tenant_ai_dedup_cache SET expires_at = now() - interval '10 seconds' \
         WHERE tenant_id = $1::text::uuid",
        &[&hex_bytes(&t1.tid)],
    )?;
    let (st_exp, body_exp) = post_cbor(
        &rt,
        &app,
        ROUTE_LANE_B_AI_EXTRACT_LINES,
        &t1.tid,
        &t1.dev_id,
        &t1.owner_sess_id,
        wire_shared,
    )?;
    assert_eq!(st_exp, StatusCode::OK);
    assert_eq!(cbor_uint_field(&body_exp, "cache_hit")?, 0);
    assert_eq!(cbor_uint_field(&body_exp, "requests_used")?, 3);

    // 7. Quota exhausted (3/3) -> 429 TOO_MANY_REQUESTS on a new payload.
    let (_, wire_new) = encode_extract_req(&make_raw_lines(1, "QuotaOver"), &[])?;
    let (st_q, body_q) = post_cbor(
        &rt,
        &app,
        ROUTE_LANE_B_AI_EXTRACT_LINES,
        &t1.tid,
        &t1.dev_id,
        &t1.owner_sess_id,
        wire_new,
    )?;
    assert_eq!(st_q, StatusCode::TOO_MANY_REQUESTS);
    assert!(body_contains_ascii(&body_q, "AI_QUOTA_EXCEEDED"));

    // 8. Usage status reflects exact requests_used=3, cache_hits=1, tokens_used > 0.
    let (st_u, body_u) = post_cbor(
        &rt,
        &app,
        ROUTE_LANE_B_AI_USAGE_STATUS,
        &t1.tid,
        &t1.dev_id,
        &t1.owner_sess_id,
        usage_body,
    )?;
    assert_eq!(st_u, StatusCode::OK);
    assert_eq!(cbor_uint_field(&body_u, "requests_used")?, 3);
    assert_eq!(cbor_uint_field(&body_u, "cache_hits")?, 1);
    assert!(cbor_uint_field(&body_u, "tokens_used")? > 0);
    Ok(())
}
