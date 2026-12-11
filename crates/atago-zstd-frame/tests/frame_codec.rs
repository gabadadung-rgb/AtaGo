//! Frame codec tests (ADR-0164 K2-β): round trips, plain fallback, bounded decoding.

use atago_zstd_frame::{
    compress_zstd_dict_or_plain, decompress_zstd_dict_or_plain_bounded, FrameError,
    DICT_ID_RESERVED, DICT_ID_V1, FRAME_ABSOLUTE_MAX_UNCOMPRESSED_BYTES, FRAME_HEADER_LEN,
    FRAME_MAGIC,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Mirrors DEFAULT_ZSTD_LEVEL in atago-client-engine and atago-server.
const LEVEL: i32 = 3;
const LIMIT: usize = 1024 * 1024;
const ZSTD_FRAME_MAGIC_LE: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const DICT_ID_RANGE: core::ops::Range<usize> = 4..8;
const DECLARED_LEN_RANGE: core::ops::Range<usize> = 8..12;
const UNKNOWN_DICT_ID: u32 = 999;
const SAMPLE_RECORDS: usize = 64;
const FORGED_DECLARED_LEN: u32 = 10;
const TRUNCATE_BYTES: usize = 5;

fn sample() -> Vec<u8> {
    (0..SAMPLE_RECORDS)
        .map(|i| format!("item-{i:04};price={};", 1_000 + i * 500))
        .collect::<String>()
        .into_bytes()
}

fn len_u32(bytes: &[u8]) -> Result<u32, Box<dyn std::error::Error>> {
    Ok(u32::try_from(bytes.len())?)
}

fn forged_header(dict_id: u32, declared_len: u32) -> Vec<u8> {
    let mut out = FRAME_MAGIC.to_vec();
    out.extend_from_slice(&dict_id.to_le_bytes());
    out.extend_from_slice(&declared_len.to_le_bytes());
    out
}

fn set_declared_len(frame: &mut [u8], len: u32) -> TestResult {
    frame
        .get_mut(DECLARED_LEN_RANGE)
        .ok_or("frame too short")?
        .copy_from_slice(&len.to_le_bytes());
    Ok(())
}

#[test]
fn dict_frame_round_trips_with_header() -> TestResult {
    let raw = sample();
    let frame = compress_zstd_dict_or_plain(&raw, Some(DICT_ID_V1), LEVEL)?;
    assert!(frame.starts_with(&FRAME_MAGIC));
    assert_eq!(
        frame.get(DICT_ID_RANGE),
        Some(&DICT_ID_V1.to_le_bytes()[..])
    );
    assert_eq!(
        frame.get(DECLARED_LEN_RANGE),
        Some(&len_u32(&raw)?.to_le_bytes()[..])
    );
    assert_eq!(decompress_zstd_dict_or_plain_bounded(&frame, LIMIT)?, raw);
    Ok(())
}

#[test]
fn plain_frame_round_trips_without_header() -> TestResult {
    let raw = sample();
    let frame = compress_zstd_dict_or_plain(&raw, None, LEVEL)?;
    assert!(frame.starts_with(&ZSTD_FRAME_MAGIC_LE));
    assert_eq!(decompress_zstd_dict_or_plain_bounded(&frame, LIMIT)?, raw);
    Ok(())
}

#[test]
fn empty_input_round_trips_in_both_modes() -> TestResult {
    for dict_id in [None, Some(DICT_ID_V1)] {
        let frame = compress_zstd_dict_or_plain(&[], dict_id, LEVEL)?;
        assert_eq!(
            decompress_zstd_dict_or_plain_bounded(&frame, LIMIT)?,
            Vec::<u8>::new()
        );
    }
    Ok(())
}

#[test]
fn encoder_rejects_reserved_dict_id() {
    let result = compress_zstd_dict_or_plain(&sample(), Some(DICT_ID_RESERVED), LEVEL);
    assert_eq!(result, Err(FrameError::ReservedDictId));
}

#[test]
fn encoder_rejects_unknown_dict_id() {
    let result = compress_zstd_dict_or_plain(&sample(), Some(UNKNOWN_DICT_ID), LEVEL);
    assert_eq!(result, Err(FrameError::UnknownDict(UNKNOWN_DICT_ID)));
}

#[test]
fn encoder_rejects_input_above_absolute_limit() {
    let raw = vec![0u8; FRAME_ABSOLUTE_MAX_UNCOMPRESSED_BYTES + 1];
    for dict_id in [None, Some(DICT_ID_V1)] {
        let result = compress_zstd_dict_or_plain(&raw, dict_id, LEVEL);
        assert_eq!(result, Err(FrameError::LengthExceedsLimit));
    }
}

#[test]
fn decoder_rejects_declared_len_above_caller_limit() -> TestResult {
    let raw = sample();
    let frame = compress_zstd_dict_or_plain(&raw, Some(DICT_ID_V1), LEVEL)?;
    let limit = raw.len().saturating_sub(1);
    let result = decompress_zstd_dict_or_plain_bounded(&frame, limit);
    assert_eq!(result, Err(FrameError::LengthExceedsLimit));
    Ok(())
}

#[test]
fn decoder_caps_limit_at_absolute_maximum() -> TestResult {
    let declared = u32::try_from(FRAME_ABSOLUTE_MAX_UNCOMPRESSED_BYTES + 1)?;
    for len in [declared, u32::MAX] {
        let frame = forged_header(DICT_ID_V1, len);
        let result = decompress_zstd_dict_or_plain_bounded(&frame, usize::MAX);
        assert_eq!(result, Err(FrameError::LengthExceedsLimit));
    }
    Ok(())
}

#[test]
fn decoder_rejects_declared_len_larger_than_actual() -> TestResult {
    let raw = sample();
    let mut frame = compress_zstd_dict_or_plain(&raw, Some(DICT_ID_V1), LEVEL)?;
    set_declared_len(&mut frame, len_u32(&raw)? + 1)?;
    let result = decompress_zstd_dict_or_plain_bounded(&frame, LIMIT);
    assert_eq!(result, Err(FrameError::LengthMismatch));
    Ok(())
}

#[test]
fn decoder_rejects_declared_len_smaller_than_actual() -> TestResult {
    let raw = sample();
    let mut frame = compress_zstd_dict_or_plain(&raw, Some(DICT_ID_V1), LEVEL)?;
    set_declared_len(&mut frame, len_u32(&raw)? - 1)?;
    let result = decompress_zstd_dict_or_plain_bounded(&frame, LIMIT);
    assert_eq!(result, Err(FrameError::Decompress));
    Ok(())
}

#[test]
fn decoder_rejects_unknown_dict_in_header() {
    let frame = forged_header(UNKNOWN_DICT_ID, FORGED_DECLARED_LEN);
    let result = decompress_zstd_dict_or_plain_bounded(&frame, LIMIT);
    assert_eq!(result, Err(FrameError::UnknownDict(UNKNOWN_DICT_ID)));
}

#[test]
fn decoder_rejects_reserved_dict_in_header() {
    let frame = forged_header(DICT_ID_RESERVED, FORGED_DECLARED_LEN);
    let result = decompress_zstd_dict_or_plain_bounded(&frame, LIMIT);
    assert_eq!(result, Err(FrameError::ReservedDictId));
}

#[test]
fn decoder_rejects_truncated_header() {
    let mut frame = FRAME_MAGIC.to_vec();
    frame.extend_from_slice(&[1, 0]);
    let result = decompress_zstd_dict_or_plain_bounded(&frame, LIMIT);
    assert_eq!(result, Err(FrameError::Truncated));
}

#[test]
fn decoder_rejects_dict_frame_without_header() -> TestResult {
    let frame = compress_zstd_dict_or_plain(&sample(), Some(DICT_ID_V1), LEVEL)?;
    let body = frame.get(FRAME_HEADER_LEN..).ok_or("frame too short")?;
    let result = decompress_zstd_dict_or_plain_bounded(body, LIMIT);
    assert_eq!(result, Err(FrameError::Decompress));
    Ok(())
}

#[test]
fn decoder_rejects_truncated_dict_body() -> TestResult {
    let frame = compress_zstd_dict_or_plain(&sample(), Some(DICT_ID_V1), LEVEL)?;
    let cut = frame.len().saturating_sub(TRUNCATE_BYTES);
    let truncated = frame.get(..cut).ok_or("frame too short")?;
    let result = decompress_zstd_dict_or_plain_bounded(truncated, LIMIT);
    assert_eq!(result, Err(FrameError::Decompress));
    Ok(())
}

#[test]
fn decoder_rejects_plain_output_above_limit() -> TestResult {
    let raw = sample();
    let frame = compress_zstd_dict_or_plain(&raw, None, LEVEL)?;
    let limit = raw.len().saturating_sub(1);
    let result = decompress_zstd_dict_or_plain_bounded(&frame, limit);
    assert_eq!(result, Err(FrameError::Decompress));
    Ok(())
}

#[test]
fn decoder_rejects_garbage() {
    let result = decompress_zstd_dict_or_plain_bounded(b"bukan zstd", LIMIT);
    assert_eq!(result, Err(FrameError::Decompress));
}
