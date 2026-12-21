//! Pure unit & wire-codec tests for `H5-zeta` PII side-channel (`atago-server`).

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::indexing_slicing,
    clippy::float_arithmetic
)]

use atago_core::cbor::{encode, CborValue};
use atago_core::pii_envelope::{PiiServerKey, ServerKeyState};
use atago_server::pii_http::validate_pii_headers;
use atago_server::pii_store_db::payload_references_party;
use atago_server::pii_tombstone_signer::{parse_pii_server_keys_text, validate_pii_server_keys};
use atago_server::pii_wire::{
    decode_pii_erase_request, decode_pii_sync_request, encode_pii_erase_response,
    encode_pii_sync_response, PiiEraseRequest, PiiEraseResponse, PiiPullItem, PiiSyncRequest,
    PiiSyncResponse, PiiUploadResult,
};
use axum::http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue};
use ed25519_dalek::SigningKey;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PII_NAME: &str = "Warung Contoh";
const PII_PHONE: &str = "0800-0000-0000";

fn pub_from_seed(seed: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[test]
fn validate_server_keys_enforces_min_two_and_single_active() -> TestResult {
    let k1 = PiiServerKey {
        key_id: [1u8; 16],
        ed25519_pub: pub_from_seed(11),
        state: ServerKeyState::Active,
    };
    let k2 = PiiServerKey {
        key_id: [2u8; 16],
        ed25519_pub: pub_from_seed(22),
        state: ServerKeyState::VerifyOnly,
    };
    assert_eq!(validate_pii_server_keys(&[k1, k2])?, [1u8; 16]);
    assert!(validate_pii_server_keys(&[]).is_err());
    assert!(validate_pii_server_keys(&[k1]).is_err());

    let dup_id = PiiServerKey {
        key_id: [1u8; 16],
        ..k2
    };
    assert!(validate_pii_server_keys(&[k1, dup_id]).is_err());

    let nil_id = PiiServerKey {
        key_id: [0u8; 16],
        ..k2
    };
    assert!(validate_pii_server_keys(&[k1, nil_id]).is_err());

    let two_active = PiiServerKey {
        state: ServerKeyState::Active,
        ..k2
    };
    assert!(validate_pii_server_keys(&[k1, two_active]).is_err());

    let zero_active = PiiServerKey {
        state: ServerKeyState::VerifyOnly,
        ..k1
    };
    assert!(validate_pii_server_keys(&[zero_active, k2]).is_err());

    let zero_pub = PiiServerKey {
        ed25519_pub: [0u8; 32],
        ..k2
    };
    assert!(validate_pii_server_keys(&[k1, zero_pub]).is_err());
    Ok(())
}

#[test]
fn parse_server_keys_text_sorts_deterministically() -> TestResult {
    let id_hi = [0x09u8; 16];
    let id_lo = [0x01u8; 16];
    let text = format!(
        "# comment\n{} {} active\n\n{} {} verify_only\n",
        hex_lower(&id_hi),
        hex_lower(&pub_from_seed(33)),
        hex_lower(&id_lo),
        hex_lower(&pub_from_seed(44)),
    );
    let parsed = parse_pii_server_keys_text(&text)?;
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed.first().map(|k| k.key_id), Some(id_lo));
    assert_eq!(parsed.get(1).map(|k| k.key_id), Some(id_hi));
    Ok(())
}

#[test]
fn headers_reject_compression_and_require_cbor() {
    let mut ok = HeaderMap::new();
    ok.insert(CONTENT_TYPE, HeaderValue::from_static("application/cbor"));
    assert!(validate_pii_headers(&ok).is_ok());

    ok.insert(CONTENT_ENCODING, HeaderValue::from_static("identity"));
    assert!(validate_pii_headers(&ok).is_ok());

    for bad_enc in ["zstd", "gzip", "br", "deflate"] {
        let mut h = HeaderMap::new();
        h.insert(CONTENT_TYPE, HeaderValue::from_static("application/cbor"));
        if let Ok(val) = HeaderValue::from_str(bad_enc) {
            h.insert(CONTENT_ENCODING, val);
        }
        assert!(validate_pii_headers(&h).is_err(), "must reject {bad_enc}");
    }

    let mut bad_ct = HeaderMap::new();
    bad_ct.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    assert!(validate_pii_headers(&bad_ct).is_err());
}

#[test]
fn debug_formatting_redacts_all_pii_and_envelope_bytes() {
    let sentinel = format!("{PII_NAME} {PII_PHONE}").into_bytes();
    let sync_req = PiiSyncRequest {
        upload_frames: vec![sentinel.clone()],
        after_seq: 0,
        limit: 10,
        upload_only: false,
    };
    let erase_req = PiiEraseRequest {
        erase_envelope_frame: sentinel.clone(),
        confirm_offline_devices: false,
    };
    let sync_resp = PiiSyncResponse {
        uploads: vec![PiiUploadResult {
            envelope_hash: Some([0xAA; 32]),
            outcome: "APPLIED",
            reject_code: None,
            sync_seq: Some(1),
        }],
        items: vec![
            PiiPullItem::Active {
                sync_seq: 1,
                party_ref: [1; 16],
                envelope_frame: sentinel.clone(),
            },
            PiiPullItem::Tombstone {
                sync_seq: 2,
                party_ref: [2; 16],
                erased_at_us: 100,
                tombstone: sentinel.clone(),
            },
        ],
        next_seq: 2,
        has_more: false,
        server_verify_keys: Vec::new(),
    };
    let erase_resp = PiiEraseResponse {
        outcome: "APPLIED",
        sync_seq: 2,
        erased_at_us: 100,
        tombstone: sentinel,
        server_verify_keys: Vec::new(),
    };
    for dbg in [
        format!("{sync_req:?}"),
        format!("{erase_req:?}"),
        format!("{sync_resp:?}"),
        format!("{erase_resp:?}"),
    ] {
        assert!(!dbg.contains(PII_NAME));
        assert!(!dbg.contains(PII_PHONE));
    }
    assert!(encode_pii_sync_response(&sync_resp).is_ok());
    assert!(encode_pii_erase_response(&erase_resp).is_ok());
}

#[test]
fn cbor_decoders_enforce_strict_keys_and_bounds() -> TestResult {
    let valid_sync = encode(&CborValue::Map(vec![
        ("upload_frames", CborValue::MapList(vec![])),
        ("after_seq", CborValue::Uint(0)),
        ("limit", CborValue::Uint(32)),
        ("upload_only", CborValue::Uint(1)),
    ]))?;
    let parsed = decode_pii_sync_request(&valid_sync)?;
    assert!(parsed.upload_only);
    assert_eq!(parsed.limit, 32);

    let bad_limit = encode(&CborValue::Map(vec![
        ("upload_frames", CborValue::MapList(vec![])),
        ("after_seq", CborValue::Uint(0)),
        ("limit", CborValue::Uint(65)),
        ("upload_only", CborValue::Uint(0)),
    ]))?;
    assert!(decode_pii_sync_request(&bad_limit).is_err());

    let extra_key = encode(&CborValue::Map(vec![
        ("upload_frames", CborValue::MapList(vec![])),
        ("after_seq", CborValue::Uint(0)),
        ("limit", CborValue::Uint(10)),
        ("upload_only", CborValue::Uint(0)),
        ("extra", CborValue::Uint(1)),
    ]))?;
    assert!(decode_pii_sync_request(&extra_key).is_err());

    let too_many: Vec<Vec<(&str, CborValue<'_>)>> = (0..65)
        .map(|_| vec![("frame", CborValue::Bytes(&[1u8; 4]))])
        .collect();
    let over_frames = encode(&CborValue::Map(vec![
        ("upload_frames", CborValue::MapList(too_many)),
        ("after_seq", CborValue::Uint(0)),
        ("limit", CborValue::Uint(10)),
        ("upload_only", CborValue::Uint(0)),
    ]))?;
    assert!(decode_pii_sync_request(&over_frames).is_err());

    let erase_extra = encode(&CborValue::Map(vec![
        ("erase_envelope_frame", CborValue::Bytes(&[1u8; 8])),
        ("confirm_offline_devices", CborValue::Uint(0)),
        ("unexpected", CborValue::Uint(1)),
    ]))?;
    assert!(decode_pii_erase_request(&erase_extra).is_err());
    Ok(())
}

#[test]
fn targeted_payload_scanner_matches_only_target_party_and_fails_closed() -> TestResult {
    let party_a = [0xAAu8; 16];
    let party_b = [0xBBu8; 16];

    let nested_a = encode(&CborValue::Map(vec![(
        "body",
        CborValue::Map(vec![("customer_id", CborValue::Bytes(&party_a))]),
    )]))?;
    let nested_b = encode(&CborValue::Map(vec![(
        "body",
        CborValue::Map(vec![("customer_id", CborValue::Bytes(&party_b))]),
    )]))?;

    assert!(payload_references_party(&nested_a, &party_a));
    assert!(!payload_references_party(&nested_b, &party_a));
    assert!(payload_references_party(&nested_b, &party_b));
    assert!(payload_references_party(b"\xff\xff\x01", &party_a));
    Ok(())
}
