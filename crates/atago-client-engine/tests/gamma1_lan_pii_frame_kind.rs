//! `12B-5γ1` tests for dedicated `LanFrameKind::LanPiiSyncBatch` dispatch and
//! fail-closed non-compression (`G-FIELD-0b-LAN-NOTES.md`, `party-pii-sidechannel-v1` §8).

use atago_client_engine::constants::{
    LAN_COMPRESS_MIN_BODY_BYTES, LAN_FRAME_LENGTH_BYTES, LAN_FRAME_SCHEMA_V1, LAN_PROTOCOL_VERSION,
    LAN_SESSION_ID_LEN,
};
use atago_client_engine::lan_body_codec::{
    unwrap_body_from_wire, wrap_body_for_wire, LanBodyError,
};
use atago_client_engine::lan_transport::{
    decode_lan_frame_with_dict, encode_lan_frame, encode_lan_frame_with_dict, LanFrame,
    LanFrameKind, LanTransportError,
};
use atago_client_engine::pii_lan::{decode_lan_pii_batch, encode_lan_pii_batch, LanPiiSyncBatch};
use atago_core::cbor::{encode, CborValue};
use atago_zstd_frame::{compress_zstd_dict_or_plain, DICT_ID_V1, FRAME_MAGIC};

const TEST_SESSION_ID: [u8; LAN_SESSION_ID_LEN] = [0x42; LAN_SESSION_ID_LEN];
const COMPRESSIBLE_FACTOR: usize = 4;
const FILLER_BYTE: u8 = 0x50;

fn pii_frame(body_cbor: Vec<u8>) -> LanFrame {
    LanFrame {
        schema: LAN_FRAME_SCHEMA_V1,
        protocol_version: LAN_PROTOCOL_VERSION,
        session_id: TEST_SESSION_ID,
        sequence: 1,
        kind: LanFrameKind::LanPiiSyncBatch,
        body_cbor,
    }
}

fn contains_frame_magic(wire: &[u8]) -> bool {
    wire.windows(FRAME_MAGIC.len()).any(|w| w == FRAME_MAGIC)
}

fn compressible_cbor_body() -> Result<Vec<u8>, String> {
    let filler = vec![FILLER_BYTE; LAN_COMPRESS_MIN_BODY_BYTES * COMPRESSIBLE_FACTOR];
    encode(&CborValue::Map(vec![(
        "active_frames",
        CborValue::Bytes(filler.as_slice()),
    )]))
    .map_err(|err| err.to_string())
}

fn raw_frame_with_kind_and_body(kind: &str, wire_body: &[u8]) -> Result<Vec<u8>, String> {
    let root = CborValue::Map(vec![
        ("schema", CborValue::Uint(LAN_FRAME_SCHEMA_V1)),
        (
            "protocol_version",
            CborValue::Uint(u64::from(LAN_PROTOCOL_VERSION)),
        ),
        ("session_id", CborValue::Bytes(TEST_SESSION_ID.as_slice())),
        ("sequence", CborValue::Uint(1)),
        ("kind", CborValue::Text(kind)),
        ("body", CborValue::Bytes(wire_body)),
    ]);
    let cbor = encode(&root).map_err(|err| err.to_string())?;
    let len = u32::try_from(cbor.len()).map_err(|err| err.to_string())?;
    let mut wire = Vec::with_capacity(LAN_FRAME_LENGTH_BYTES + cbor.len());
    wire.extend_from_slice(&len.to_be_bytes());
    wire.extend_from_slice(&cbor);
    Ok(wire)
}

#[test]
fn pii_sync_batch_frame_round_trips_distinct_from_envelope_batch() -> Result<(), String> {
    let body = encode_lan_pii_batch(&LanPiiSyncBatch {
        active_frames: Vec::new(),
        tombstones: Vec::new(),
        verify_keys: Vec::new(),
    })
    .map_err(|err| err.to_string())?;
    let frame = pii_frame(body.clone());
    let wire_plain = encode_lan_frame(&frame).map_err(|err| err.to_string())?;
    let wire_with_dict =
        encode_lan_frame_with_dict(&frame, Some(DICT_ID_V1)).map_err(|err| err.to_string())?;

    assert_eq!(wire_with_dict, wire_plain);
    assert!(!contains_frame_magic(&wire_with_dict));

    let decoded = decode_lan_frame_with_dict(&wire_with_dict, Some(DICT_ID_V1))
        .map_err(|err| err.to_string())?;
    assert_eq!(decoded.kind, LanFrameKind::LanPiiSyncBatch);
    assert_ne!(decoded.kind, LanFrameKind::LanEnvelopeBatch);
    let batch = decode_lan_pii_batch(&decoded.body_cbor).map_err(|err| err.to_string())?;
    assert!(batch.active_frames.is_empty());
    assert!(batch.tombstones.is_empty());
    assert!(batch.verify_keys.is_empty());
    Ok(())
}

#[test]
fn pii_sync_batch_never_compresses_even_when_dict_negotiated() -> Result<(), String> {
    let large_body = compressible_cbor_body()?;
    let wrapped = wrap_body_for_wire(
        &LanFrameKind::LanPiiSyncBatch,
        &large_body,
        Some(DICT_ID_V1),
    )
    .map_err(|err| err.to_string())?;
    assert_eq!(wrapped, large_body);
    assert!(!contains_frame_magic(&wrapped));

    let frame = pii_frame(large_body);
    let wire_no_dict = encode_lan_frame(&frame).map_err(|err| err.to_string())?;
    let wire_dict =
        encode_lan_frame_with_dict(&frame, Some(DICT_ID_V1)).map_err(|err| err.to_string())?;
    assert_eq!(wire_dict, wire_no_dict);
    assert!(!contains_frame_magic(&wire_dict));
    Ok(())
}

#[test]
fn pii_sync_batch_rejects_smuggled_agz_frame_fail_closed() -> Result<(), String> {
    let large_body = compressible_cbor_body()?;
    let smuggled = compress_zstd_dict_or_plain(&large_body, Some(DICT_ID_V1), 3)
        .map_err(|err| err.to_string())?;
    assert!(smuggled.starts_with(&FRAME_MAGIC));

    assert_eq!(
        unwrap_body_from_wire(&LanFrameKind::LanPiiSyncBatch, &smuggled, Some(DICT_ID_V1)),
        Err(LanBodyError::InvalidBody)
    );
    assert_eq!(
        unwrap_body_from_wire(&LanFrameKind::LanPiiSyncBatch, &smuggled, None),
        Err(LanBodyError::InvalidBody)
    );

    let wire = raw_frame_with_kind_and_body("lan_pii_sync_batch", &smuggled)?;
    assert_eq!(
        decode_lan_frame_with_dict(&wire, Some(DICT_ID_V1)),
        Err(LanTransportError::InvalidFrame)
    );
    assert!(decode_lan_pii_batch(&smuggled).is_err());
    Ok(())
}

#[test]
fn unknown_lan_frame_kind_still_rejected_fail_closed() -> Result<(), String> {
    let wire = raw_frame_with_kind_and_body("lan_pii_sync_batch_v2_unknown", &[0xA0])?;
    assert_eq!(
        decode_lan_frame_with_dict(&wire, None),
        Err(LanTransportError::FrameKindInvalid)
    );
    Ok(())
}
