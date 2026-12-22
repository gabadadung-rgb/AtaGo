//! K2-β4 B-2 (ADR-0164 §14): wrapping of LAN frame bodies with the negotiated zstd dictionary.

use atago_client_engine::constants::{
    LAN_COMPRESS_MIN_BODY_BYTES, LAN_MAX_DECOMPRESSED_BODY_BYTES,
};
use atago_client_engine::lan_body_codec::{
    unwrap_body_from_wire, wrap_body_for_wire, LanBodyError,
};
use atago_client_engine::lan_transport::LanFrameKind;
use atago_core::cbor::{encode, CborValue};
use atago_zstd_frame::{compress_zstd_dict_or_plain, DICT_ID_V1, FRAME_HEADER_LEN, FRAME_MAGIC};

const ENCODE_FAILED: &str = "test fixture encode failed";
const COMPRESS_FAILED: &str = "test fixture compress failed";
const HEADER_MISSING: &str = "test fixture has no frame header";
const REPEATED_BYTE: u8 = 0x5a;
const UNUSED_DICT_ID: u32 = 2;
const RESERVED_DICT_ID: u32 = 0;
const FIXTURE_LEVEL: i32 = 3;
const LARGE_BODY_FACTOR: usize = 8;
const RANDOM_FILLER_LEN: usize = 512;
const LENGTH_SEARCH_WINDOW: usize = 16;
const LCG_MULTIPLIER: u64 = 6_364_136_223_846_793_005;
const LCG_INCREMENT: u64 = 1_442_695_040_888_963_407;
const LCG_SEED: u64 = 0x9e37_79b9_7f4a_7c15;
const LCG_TOP_BYTE_SHIFT: u32 = 56;

fn batch_kind() -> LanFrameKind {
    LanFrameKind::LanEnvelopeBatch
}

fn non_batch_kinds() -> Vec<LanFrameKind> {
    vec![
        LanFrameKind::LanHello,
        LanFrameKind::LanRosterSnapshot,
        LanFrameKind::LanBucketSummary,
        LanFrameKind::LanBucketRequest,
        LanFrameKind::LanPiiSyncBatch,
        LanFrameKind::LanFulfillmentRelease,
        LanFrameKind::LanOwnerAlert,
        LanFrameKind::LanAck,
        LanFrameKind::LanError,
    ]
}

fn body_with_filler(filler: &[u8]) -> Result<Vec<u8>, String> {
    encode(&CborValue::Map(vec![("events", CborValue::Bytes(filler))]))
        .map_err(|_| ENCODE_FAILED.to_string())
}

fn body_of_len(target: usize) -> Result<Vec<u8>, String> {
    for filler_len in target.saturating_sub(LENGTH_SEARCH_WINDOW)..=target {
        let body = body_with_filler(&vec![REPEATED_BYTE; filler_len])?;
        if body.len() == target {
            return Ok(body);
        }
    }
    Err(format!("no fixture body of {target} bytes"))
}

fn large_body() -> Result<Vec<u8>, String> {
    body_of_len(LAN_COMPRESS_MIN_BODY_BYTES * LARGE_BODY_FACTOR)
}

fn incompressible_body() -> Result<Vec<u8>, String> {
    let mut state = LCG_SEED;
    let filler: Vec<u8> = (0..RANDOM_FILLER_LEN)
        .map(|_| {
            state = state
                .wrapping_mul(LCG_MULTIPLIER)
                .wrapping_add(LCG_INCREMENT);
            (state >> LCG_TOP_BYTE_SHIFT) as u8
        })
        .collect();
    body_with_filler(&filler)
}

fn wrap(kind: &LanFrameKind, plain: &[u8], dict: Option<u32>) -> Result<Vec<u8>, String> {
    wrap_body_for_wire(kind, plain, dict).map_err(|error| error.to_string())
}

fn forged_frame(dict_id: u32, declared_len: u32, zstd_body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + zstd_body.len());
    out.extend_from_slice(&FRAME_MAGIC);
    out.extend_from_slice(&dict_id.to_le_bytes());
    out.extend_from_slice(&declared_len.to_le_bytes());
    out.extend_from_slice(zstd_body);
    out
}

fn compressed_with_v1(plain: &[u8]) -> Result<Vec<u8>, String> {
    compress_zstd_dict_or_plain(plain, Some(DICT_ID_V1), FIXTURE_LEVEL)
        .map_err(|_| COMPRESS_FAILED.to_string())
}

#[test]
fn body_below_threshold_stays_plain() -> Result<(), String> {
    let plain = body_of_len(LAN_COMPRESS_MIN_BODY_BYTES - 1)?;
    assert_eq!(wrap(&batch_kind(), &plain, Some(DICT_ID_V1))?, plain);
    Ok(())
}

#[test]
fn body_at_threshold_is_compressed_and_round_trips() -> Result<(), String> {
    let plain = body_of_len(LAN_COMPRESS_MIN_BODY_BYTES)?;
    let wire = wrap(&batch_kind(), &plain, Some(DICT_ID_V1))?;
    assert!(wire.starts_with(&FRAME_MAGIC));
    assert!(wire.len() < plain.len());
    let restored = unwrap_body_from_wire(&batch_kind(), &wire, Some(DICT_ID_V1))
        .map_err(|error| error.to_string())?;
    assert_eq!(restored, plain);
    Ok(())
}

#[test]
fn large_body_round_trips() -> Result<(), String> {
    let plain = large_body()?;
    let wire = wrap(&batch_kind(), &plain, Some(DICT_ID_V1))?;
    assert!(wire.starts_with(&FRAME_MAGIC));
    let restored = unwrap_body_from_wire(&batch_kind(), &wire, Some(DICT_ID_V1))
        .map_err(|error| error.to_string())?;
    assert_eq!(restored, plain);
    Ok(())
}

#[test]
fn without_negotiated_dictionary_the_body_is_never_wrapped() -> Result<(), String> {
    let plain = large_body()?;
    assert_eq!(wrap(&batch_kind(), &plain, None)?, plain);
    Ok(())
}

#[test]
fn only_envelope_batches_are_ever_compressed() -> Result<(), String> {
    let plain = large_body()?;
    for kind in &non_batch_kinds() {
        assert_eq!(wrap(kind, &plain, Some(DICT_ID_V1))?, plain);
    }
    Ok(())
}

#[test]
fn a_larger_compressed_form_is_not_used() -> Result<(), String> {
    let plain = incompressible_body()?;
    assert_eq!(wrap(&batch_kind(), &plain, Some(DICT_ID_V1))?, plain);
    Ok(())
}

#[test]
fn an_unregistered_or_reserved_dictionary_id_fails_closed() -> Result<(), String> {
    let plain = large_body()?;
    for dict_id in [UNUSED_DICT_ID, RESERVED_DICT_ID] {
        assert_eq!(
            wrap_body_for_wire(&batch_kind(), &plain, Some(dict_id)),
            Err(LanBodyError::InvalidBody)
        );
    }
    Ok(())
}

#[test]
fn plain_wire_bodies_pass_through_unchanged() -> Result<(), String> {
    let plain = large_body()?;
    for dict in [None, Some(DICT_ID_V1)] {
        let restored = unwrap_body_from_wire(&batch_kind(), &plain, dict)
            .map_err(|error| error.to_string())?;
        assert_eq!(restored, plain);
    }
    Ok(())
}

#[test]
fn a_dictionary_frame_without_negotiated_dictionary_is_rejected() -> Result<(), String> {
    let wire = compressed_with_v1(&large_body()?)?;
    assert_eq!(
        unwrap_body_from_wire(&batch_kind(), &wire, None),
        Err(LanBodyError::InvalidBody)
    );
    Ok(())
}

#[test]
fn a_dictionary_frame_on_any_other_frame_kind_is_rejected() -> Result<(), String> {
    let wire = compressed_with_v1(&large_body()?)?;
    for kind in &non_batch_kinds() {
        assert_eq!(
            unwrap_body_from_wire(kind, &wire, Some(DICT_ID_V1)),
            Err(LanBodyError::InvalidBody)
        );
    }
    Ok(())
}

#[test]
fn a_dictionary_id_that_differs_from_the_negotiated_one_is_rejected() -> Result<(), String> {
    let wire = compressed_with_v1(&large_body()?)?;
    assert_eq!(
        unwrap_body_from_wire(&batch_kind(), &wire, Some(UNUSED_DICT_ID)),
        Err(LanBodyError::InvalidBody)
    );
    Ok(())
}

#[test]
fn a_header_with_the_reserved_dictionary_id_is_rejected() -> Result<(), String> {
    let plain = large_body()?;
    let wire = compressed_with_v1(&plain)?;
    let zstd_body = wire.get(FRAME_HEADER_LEN..).ok_or(HEADER_MISSING)?;
    let declared = u32::try_from(plain.len()).map_err(|error| error.to_string())?;
    let forged = forged_frame(RESERVED_DICT_ID, declared, zstd_body);
    assert_eq!(
        unwrap_body_from_wire(&batch_kind(), &forged, Some(DICT_ID_V1)),
        Err(LanBodyError::InvalidBody)
    );
    Ok(())
}

#[test]
fn a_truncated_header_is_rejected() {
    assert_eq!(
        unwrap_body_from_wire(&batch_kind(), &FRAME_MAGIC, Some(DICT_ID_V1)),
        Err(LanBodyError::InvalidBody)
    );
}

#[test]
fn a_declared_length_above_the_limit_is_rejected() -> Result<(), String> {
    let declared =
        u32::try_from(LAN_MAX_DECOMPRESSED_BODY_BYTES + 1).map_err(|error| error.to_string())?;
    let forged = forged_frame(DICT_ID_V1, declared, &[REPEATED_BYTE]);
    assert_eq!(
        unwrap_body_from_wire(&batch_kind(), &forged, Some(DICT_ID_V1)),
        Err(LanBodyError::InvalidBody)
    );
    Ok(())
}

#[test]
fn a_declared_length_that_differs_from_the_real_one_is_rejected() -> Result<(), String> {
    let plain = large_body()?;
    let wire = compressed_with_v1(&plain)?;
    let zstd_body = wire.get(FRAME_HEADER_LEN..).ok_or(HEADER_MISSING)?;
    let real = u32::try_from(plain.len()).map_err(|error| error.to_string())?;
    for declared in [real - 1, real + 1] {
        let forged = forged_frame(DICT_ID_V1, declared, zstd_body);
        assert_eq!(
            unwrap_body_from_wire(&batch_kind(), &forged, Some(DICT_ID_V1)),
            Err(LanBodyError::InvalidBody)
        );
    }
    Ok(())
}
