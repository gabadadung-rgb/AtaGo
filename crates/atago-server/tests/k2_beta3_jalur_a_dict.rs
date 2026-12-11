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

use std::sync::{Arc, Mutex};

use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::{ED25519_SIG_LEN, HASH_LEN, MLDSA65_SIG_LEN, UUID_LEN};
use atago_server::api_error::ServerError;
use atago_server::http_transport::{
    build_jalur_a_router, ApiDbConnector, ServerAppState, CONTENT_ENCODING_ZSTD, HEADER_DEVICE_ID,
    HEADER_TENANT_ID, MEDIA_TYPE_CBOR, ROUTE_SYNC_INGEST, ROUTE_SYNC_STATUS,
};
use atago_server::protocol::{DeviceHorizon, InboxEventSubmission, SyncStatusReply};
use atago_server::session::{ApiSession, VerifiedApiTx};
use atago_server::wire_cbor::{
    decode_ingest_request, encode_status_response, encode_status_response_with_dicts,
    KEY_SUPPORTED_DICT_IDS, MAX_SUPPORTED_DICT_IDS, WIRE_SCHEMA_V1,
};
use atago_server::zstd_codec::{
    compress_zstd, compress_zstd_with_dict, decompress_zstd_bounded, DEFAULT_ZSTD_LEVEL,
    MAX_ZSTD_COMPRESSED_BYTES, MAX_ZSTD_DECOMPRESSED_BYTES,
};
use atago_zstd_frame::{compress_zstd_dict_or_plain, supported_dict_ids, DICT_ID_V1, FRAME_MAGIC};
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sample_event(seed: u8) -> InboxEventSubmission {
    InboxEventSubmission {
        event_id: [seed; UUID_LEN],
        device_id: [0x22; UUID_LEN],
        device_prev_hash: [0x33; HASH_LEN],
        occurred_at_us: 1_732_752_000_000_000,
        payload: vec![0xa1, 0x61, 0x61, 0x01],
        sig_ed25519: [0x44; ED25519_SIG_LEN],
        sig_mldsa65: vec![0x55; MLDSA65_SIG_LEN],
        sig_actor_ed25519: [0x66; ED25519_SIG_LEN],
        approver_actor_id: None,
        sig_approver_ed25519: None,
    }
}

fn encode_ingest_cbor(
    events: &[InboxEventSubmission],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut rows = Vec::with_capacity(events.len());
    for ev in events {
        let ts = u64::try_from(ev.occurred_at_us)?;
        rows.push(vec![
            ("event_id", CborValue::Bytes(&ev.event_id)),
            ("device_id", CborValue::Bytes(&ev.device_id)),
            ("device_prev_hash", CborValue::Bytes(&ev.device_prev_hash)),
            ("occurred_at_us", CborValue::Uint(ts)),
            ("payload", CborValue::Bytes(&ev.payload)),
            ("sig_ed25519", CborValue::Bytes(&ev.sig_ed25519)),
            ("sig_mldsa65", CborValue::Bytes(&ev.sig_mldsa65)),
            ("sig_actor_ed25519", CborValue::Bytes(&ev.sig_actor_ed25519)),
        ]);
    }
    let root = CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("events", CborValue::MapList(rows)),
    ]);
    Ok(encode(&root)?)
}

struct MockSessionRejectConnector {
    seen: Mutex<usize>,
}

impl ApiDbConnector for MockSessionRejectConnector {
    fn run_in_session<F, T>(&self, _session: &ApiSession, _op: F) -> Result<T, ServerError>
    where
        F: FnOnce(&mut VerifiedApiTx<'_>) -> Result<T, ServerError> + Send,
        T: Send,
    {
        if let Ok(mut guard) = self.seen.lock() {
            *guard += 1;
        }
        Err(ServerError::SessionNotActive)
    }
}

#[test]
fn server_decompress_accepts_dict_v1_and_plain_zstd_while_keeping_payload_raw() -> TestResult {
    let ev = sample_event(0x11);
    let raw_cbor = encode_ingest_cbor(std::slice::from_ref(&ev))?;

    let dict_frame = compress_zstd_with_dict(&raw_cbor, Some(DICT_ID_V1), DEFAULT_ZSTD_LEVEL)?;
    assert!(dict_frame.starts_with(&FRAME_MAGIC));
    let decoded_from_dict = decompress_zstd_bounded(
        &dict_frame,
        MAX_ZSTD_COMPRESSED_BYTES,
        MAX_ZSTD_DECOMPRESSED_BYTES,
    )?;
    assert_eq!(decoded_from_dict, raw_cbor);
    let parsed_dict = decode_ingest_request(&decoded_from_dict)?;
    assert_eq!(
        parsed_dict.first().map(|e| e.payload.as_slice()),
        Some(ev.payload.as_slice())
    );

    let plain_frame = compress_zstd(&raw_cbor, DEFAULT_ZSTD_LEVEL)?;
    let decoded_from_plain = decompress_zstd_bounded(
        &plain_frame,
        MAX_ZSTD_COMPRESSED_BYTES,
        MAX_ZSTD_DECOMPRESSED_BYTES,
    )?;
    assert_eq!(decoded_from_plain, raw_cbor);
    Ok(())
}

#[test]
fn server_decompress_rejects_dict_id_zero_unknown_dict_and_oversized_declared_len() -> TestResult {
    let mut dict_zero = Vec::new();
    dict_zero.extend_from_slice(&FRAME_MAGIC);
    dict_zero.extend_from_slice(&0u32.to_le_bytes());
    dict_zero.extend_from_slice(&4u32.to_le_bytes());
    dict_zero.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]);
    assert_eq!(
        decompress_zstd_bounded(&dict_zero, 1024, 1024),
        Err(ServerError::InvalidCompression)
    );

    let mut dict_unknown = Vec::new();
    dict_unknown.extend_from_slice(&FRAME_MAGIC);
    dict_unknown.extend_from_slice(&99u32.to_le_bytes());
    dict_unknown.extend_from_slice(&4u32.to_le_bytes());
    dict_unknown.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]);
    assert_eq!(
        decompress_zstd_bounded(&dict_unknown, 1024, 1024),
        Err(ServerError::InvalidCompression)
    );

    let mut dict_bomb = Vec::new();
    dict_bomb.extend_from_slice(&FRAME_MAGIC);
    dict_bomb.extend_from_slice(&DICT_ID_V1.to_le_bytes());
    dict_bomb.extend_from_slice(&8193u32.to_le_bytes());
    dict_bomb.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]);
    assert_eq!(
        decompress_zstd_bounded(&dict_bomb, 1024, 8192),
        Err(ServerError::DecompressedPayloadTooLarge { max: 8192 })
    );

    // Truncated AGZ\x01 header must also fail closed as InvalidCompression
    assert_eq!(
        decompress_zstd_bounded(&FRAME_MAGIC, 1024, 1024),
        Err(ServerError::InvalidCompression)
    );
    Ok(())
}

#[test]
fn status_response_advertises_packed_supported_dict_ids_and_validates_bounds() -> TestResult {
    let reply = SyncStatusReply {
        horizon: DeviceHorizon {
            device_head_hash: [0x88; HASH_LEN],
            last_accepted_occurred_at: Some(1_732_752_000_000_000),
        },
        statuses: Vec::new(),
        server_now_micros: 1_732_752_005_000_000,
    };
    let encoded = encode_status_response(&reply)?;
    let CborValue::Map(entries) = decode_deterministic(&encoded)? else {
        return Err("expected CBOR map".into());
    };
    let dict_bytes = entries
        .iter()
        .find(|(k, _)| *k == KEY_SUPPORTED_DICT_IDS)
        .and_then(|(_, v)| match v {
            CborValue::Bytes(b) => Some(*b),
            _ => None,
        })
        .ok_or("missing supported_dict_ids bytes field")?;
    let mut expected = Vec::new();
    for id in supported_dict_ids() {
        expected.extend_from_slice(&id.to_le_bytes());
    }
    assert_eq!(dict_bytes, expected.as_slice());

    assert_eq!(
        encode_status_response_with_dicts(&reply, &[0]),
        Err(ServerError::InternalServerError)
    );
    let too_many: Vec<u32> = (1..=u32::try_from(MAX_SUPPORTED_DICT_IDS + 1)?).collect();
    assert_eq!(
        encode_status_response_with_dicts(&reply, &too_many),
        Err(ServerError::InternalServerError)
    );
    Ok(())
}

#[tokio::test]
async fn http_routes_accept_dict_v1_frames_before_session_check_and_reject_dict_zero() -> TestResult
{
    let mock = Arc::new(MockSessionRejectConnector {
        seen: Mutex::new(0),
    });
    let app = build_jalur_a_router(ServerAppState::new(Arc::clone(&mock)));

    let ingest_cbor = encode_ingest_cbor(&[sample_event(0x21)])?;
    let ingest_dict =
        compress_zstd_dict_or_plain(&ingest_cbor, Some(DICT_ID_V1), DEFAULT_ZSTD_LEVEL)?;
    let ingest_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_SYNC_INGEST)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(CONTENT_ENCODING, CONTENT_ENCODING_ZSTD)
                .header(AUTHORIZATION, "Bearer aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                .header(HEADER_TENANT_ID, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
                .header(HEADER_DEVICE_ID, "cccccccccccccccccccccccccccccccc")
                .body(Body::from(ingest_dict))?,
        )
        .await?;
    assert_eq!(ingest_resp.status(), StatusCode::UNAUTHORIZED);

    let status_cbor = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(WIRE_SCHEMA_V1)),
        ("event_ids", CborValue::Bytes(&[0x44; UUID_LEN])),
    ]))?;
    let status_dict =
        compress_zstd_dict_or_plain(&status_cbor, Some(DICT_ID_V1), DEFAULT_ZSTD_LEVEL)?;
    let status_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_SYNC_STATUS)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(CONTENT_ENCODING, CONTENT_ENCODING_ZSTD)
                .header(AUTHORIZATION, "Bearer aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                .header(HEADER_TENANT_ID, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
                .header(HEADER_DEVICE_ID, "cccccccccccccccccccccccccccccccc")
                .body(Body::from(status_dict))?,
        )
        .await?;
    assert_eq!(status_resp.status(), StatusCode::UNAUTHORIZED);

    let mut bad_dict_zero = Vec::new();
    bad_dict_zero.extend_from_slice(&FRAME_MAGIC);
    bad_dict_zero.extend_from_slice(&0u32.to_le_bytes());
    bad_dict_zero.extend_from_slice(&4u32.to_le_bytes());
    bad_dict_zero.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]);
    let bad_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ROUTE_SYNC_INGEST)
                .header(CONTENT_TYPE, MEDIA_TYPE_CBOR)
                .header(CONTENT_ENCODING, CONTENT_ENCODING_ZSTD)
                .header(AUTHORIZATION, "Bearer aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                .header(HEADER_TENANT_ID, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
                .header(HEADER_DEVICE_ID, "cccccccccccccccccccccccccccccccc")
                .body(Body::from(bad_dict_zero))?,
        )
        .await?;
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);
    let err_raw = bad_resp.into_body().collect().await?.to_bytes();
    let CborValue::Map(err_map) = decode_deterministic(&err_raw)? else {
        return Err("expected CBOR error map".into());
    };
    let code = err_map
        .iter()
        .find(|(k, _)| *k == "error_code")
        .and_then(|(_, v)| match v {
            CborValue::Text(t) => Some(*t),
            _ => None,
        });
    assert_eq!(code, Some("INVALID_COMPRESSION"));
    Ok(())
}
