use std::sync::Arc;

use atago_core::cbor::{encode, CborValue};
use atago_server::api_error::ServerError;
use atago_server::heavy_brain_error::HeavyBrainError;
use atago_server::heavy_brain_types::{
    AiBoundedCropInput, AiPolicyReply, AiRawLineInput, AiUsageStatusReply, AI_WIRE_SCHEMA_V1,
};
use atago_server::heavy_brain_wire::{
    compute_ai_request_blake3, decode_ai_extract_lines_request, decode_ai_policy_upsert_request,
    decode_ai_usage_status_request, encode_ai_policy_reply, encode_ai_usage_status_reply,
};
use atago_server::http_transport::{
    build_jalur_a_router, ApiDbConnector, ServerAppState, MEDIA_TYPE_CBOR,
    ROUTE_LANE_B_AI_EXTRACT_LINES, ROUTE_LANE_B_AI_POLICY_UPSERT, ROUTE_LANE_B_AI_USAGE_STATUS,
};
use atago_server::session::{ApiSession, VerifiedApiTx};
use axum::body::Body;
use axum::http::{header::CONTENT_TYPE, Method, Request, StatusCode};
use tower::ServiceExt;

struct NeverCalledConnector;
impl ApiDbConnector for NeverCalledConnector {
    fn run_in_session<F, T>(&self, _session: &ApiSession, _op: F) -> Result<T, ServerError>
    where
        F: FnOnce(&mut VerifiedApiTx<'_>) -> Result<T, ServerError> + Send,
        T: Send,
    {
        panic!("API DB must never be touched on Lane B AI TLS/validation failure")
    }
}

#[test]
fn ai_wire_rejects_foreign_catalog_hpp_and_pii_keys_and_verifies_blake3() {
    let bad_cbor = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(AI_WIRE_SCHEMA_V1)),
        ("catalog", CborValue::Text("LEAKED_SKU_LIST")),
    ]))
    .expect("encode");
    assert_eq!(
        decode_ai_extract_lines_request(&bad_cbor),
        Err(ServerError::HeavyBrain(
            HeavyBrainError::ForbiddenCatalogOrPiiKey
        ))
    );

    let bad_pol = encode(&CborValue::Map(vec![
        ("hpp", CborValue::Uint(5000)),
        ("schema", CborValue::Uint(AI_WIRE_SCHEMA_V1)),
    ]))
    .expect("encode");
    assert_eq!(
        decode_ai_policy_upsert_request(&bad_pol),
        Err(ServerError::HeavyBrain(
            HeavyBrainError::ForbiddenCatalogOrPiiKey
        ))
    );

    let lines = vec![AiRawLineInput {
        row_index: 0,
        item_text: "Beras 5kg".to_owned(),
        qty_text: "1".to_owned(),
        uom_text: "sak".to_owned(),
        price_text: "72000".to_owned(),
    }];
    let crops = vec![AiBoundedCropInput {
        hole_id: 1,
        x: 100,
        y: 200,
        w: 500,
        h: 300,
        luma_bytes: vec![0x42; 32],
    }];
    let good_hash = compute_ai_request_blake3(&lines, &crops);
    let mut bad_hash = good_hash;
    bad_hash[0] ^= 0xFF;

    let mut line_map = vec![
        ("uom_text", CborValue::Text("sak")),
        ("qty_text", CborValue::Text("1")),
        ("item_text", CborValue::Text("Beras 5kg")),
        ("row_index", CborValue::Uint(0)),
        ("price_text", CborValue::Text("72000")),
    ];
    line_map.sort_by(|(a, _), (b, _)| {
        a.len()
            .cmp(&b.len())
            .then_with(|| a.as_bytes().cmp(b.as_bytes()))
    });
    let mut crop_map = vec![
        ("h", CborValue::Uint(300)),
        ("w", CborValue::Uint(500)),
        ("x", CborValue::Uint(100)),
        ("y", CborValue::Uint(200)),
        ("hole_id", CborValue::Uint(1)),
        ("luma_bytes", CborValue::Bytes(&crops[0].luma_bytes)),
    ];
    crop_map.sort_by(|(a, _), (b, _)| {
        a.len()
            .cmp(&b.len())
            .then_with(|| a.as_bytes().cmp(b.as_bytes()))
    });

    let mut req_map = vec![
        ("crops", CborValue::MapList(vec![crop_map.clone()])),
        ("lines", CborValue::MapList(vec![line_map.clone()])),
        ("schema", CborValue::Uint(AI_WIRE_SCHEMA_V1)),
        ("request_blake3", CborValue::Bytes(&bad_hash)),
    ];
    req_map.sort_by(|(a, _), (b, _)| {
        a.len()
            .cmp(&b.len())
            .then_with(|| a.as_bytes().cmp(b.as_bytes()))
    });
    let tampered = encode(&CborValue::Map(req_map)).expect("enc");
    assert_eq!(
        decode_ai_extract_lines_request(&tampered),
        Err(ServerError::HeavyBrain(
            HeavyBrainError::RequestDigestMismatch
        ))
    );

    let mut ok_map = vec![
        ("crops", CborValue::MapList(vec![crop_map])),
        ("lines", CborValue::MapList(vec![line_map])),
        ("schema", CborValue::Uint(AI_WIRE_SCHEMA_V1)),
        ("request_blake3", CborValue::Bytes(&good_hash)),
    ];
    ok_map.sort_by(|(a, _), (b, _)| {
        a.len()
            .cmp(&b.len())
            .then_with(|| a.as_bytes().cmp(b.as_bytes()))
    });
    let valid = encode(&CborValue::Map(ok_map)).expect("enc");
    let decoded = decode_ai_extract_lines_request(&valid).expect("decode ok");
    assert_eq!(decoded.request_blake3, good_hash);
    assert_eq!(decoded.lines.len(), 1);
    assert_eq!(decoded.crops.len(), 1);

    let pol_bytes = encode_ai_policy_reply(&AiPolicyReply {
        enabled: true,
        provider_code: "mock_sim_vlm".to_owned(),
        daily_request_quota: 50,
        max_output_tokens: 1024,
        dedup_ttl_secs: 3600,
        server_now_micros: 1_750_000_000_000_000,
    })
    .expect("pol enc");
    assert!(!pol_bytes.is_empty());
    let usage_req = encode(&CborValue::Map(vec![("schema", CborValue::Uint(1))])).expect("u");
    decode_ai_usage_status_request(&usage_req).expect("usage dec");
    let usage_bytes = encode_ai_usage_status_reply(&AiUsageStatusReply {
        enabled: false,
        provider_code: String::new(),
        daily_request_quota: 100,
        max_output_tokens: 1024,
        dedup_ttl_secs: 3600,
        requests_used: 0,
        cache_hits: 0,
        tokens_used: 0,
        server_now_micros: 1_750_000_000_000_000,
    })
    .expect("usage enc");
    assert!(!usage_bytes.is_empty());
}

#[tokio::test]
async fn all_three_ai_routes_require_tls_before_touching_db() {
    let state = ServerAppState::new(Arc::new(NeverCalledConnector));
    assert!(!state.tls_enabled);
    let app = build_jalur_a_router(state);

    for route in [
        ROUTE_LANE_B_AI_POLICY_UPSERT,
        ROUTE_LANE_B_AI_EXTRACT_LINES,
        ROUTE_LANE_B_AI_USAGE_STATUS,
    ] {
        let req = Request::builder()
            .method(Method::POST)
            .uri(route)
            .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
            .body(Body::from(vec![0xA0]))
            .expect("req");
        let resp = app.clone().oneshot(req).await.expect("resp");
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "route {route} must require TLS"
        );
    }
}
