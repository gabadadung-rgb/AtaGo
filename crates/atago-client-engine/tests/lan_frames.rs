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

use atago_client_engine::constants::LAN_MAX_BATCH_EVENTS;
use atago_client_engine::lan_bucket_build::{LanBucketDigest, LAN_BUCKET_MAX_WINDOW_BUCKETS};
use atago_client_engine::lan_frames::{
    decode_ack, decode_bucket_request, decode_bucket_summary, decode_envelope_batch, decode_error,
    encode_ack, encode_bucket_request, encode_bucket_summary, encode_envelope_batch, encode_error,
    LanAck, LanBucketRequest, LanBucketSummary, LanEnvelopeBatch, LanError, LanErrorCode,
    LanFrameError,
};
use atago_core::constants::UUID_LEN;
use atago_core::ids::EventId;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BASE_BUCKET: i64 = 500_000;
const SAMPLE_ENVELOPE: [u8; 4] = [0xA1, 0x01, 0x02, 0x03];
const MAX_ERROR_FRAME_BYTES: usize = 64;
const GARBAGE_BODIES: [&[u8]; 5] = [&[], &[0xFF], &[0xF9, 0x3C, 0x00], &[0x9F, 0xFF], &[0xA0]];

fn digest(bucket_id: i64, fill: u8) -> LanBucketDigest {
    LanBucketDigest {
        bucket_id,
        hash: [fill; 32],
    }
}

fn event_id(fill: u8) -> Result<EventId, Box<dyn std::error::Error>> {
    Ok(EventId::try_from_slice(&[fill; UUID_LEN])?)
}

fn window_len() -> Result<usize, Box<dyn std::error::Error>> {
    Ok(usize::try_from(LAN_BUCKET_MAX_WINDOW_BUCKETS)?)
}

fn ascending_digests(count: usize) -> Result<Vec<LanBucketDigest>, Box<dyn std::error::Error>> {
    let mut entries = Vec::with_capacity(count);
    for offset in 0..count {
        entries.push(digest(BASE_BUCKET + i64::try_from(offset)?, 0x44));
    }
    Ok(entries)
}

#[test]
fn summary_round_trips_and_is_deterministic() -> TestResult {
    let summary = LanBucketSummary {
        entries: vec![
            digest(BASE_BUCKET, 0x11),
            digest(BASE_BUCKET + 1, 0x22),
            digest(BASE_BUCKET + 9, 0x33),
        ],
    };
    let wire = encode_bucket_summary(&summary)?;
    assert_eq!(wire, encode_bucket_summary(&summary)?);
    assert_eq!(decode_bucket_summary(&wire)?, summary);
    let empty = LanBucketSummary { entries: vec![] };
    assert_eq!(
        decode_bucket_summary(&encode_bucket_summary(&empty)?)?,
        empty
    );
    Ok(())
}

#[test]
fn summary_accepts_full_window_and_rejects_one_more() -> TestResult {
    let full = LanBucketSummary {
        entries: ascending_digests(window_len()?)?,
    };
    assert_eq!(decode_bucket_summary(&encode_bucket_summary(&full)?)?, full);
    let too_many = LanBucketSummary {
        entries: ascending_digests(window_len()? + 1)?,
    };
    assert!(matches!(
        encode_bucket_summary(&too_many),
        Err(LanFrameError::TooManyEntries)
    ));
    Ok(())
}

#[test]
fn summary_rejects_unsorted_duplicate_and_negative_buckets() {
    let unsorted = LanBucketSummary {
        entries: vec![digest(BASE_BUCKET + 1, 1), digest(BASE_BUCKET, 2)],
    };
    let duplicate = LanBucketSummary {
        entries: vec![digest(BASE_BUCKET, 1), digest(BASE_BUCKET, 2)],
    };
    let negative = LanBucketSummary {
        entries: vec![digest(-1, 1)],
    };
    assert!(matches!(
        encode_bucket_summary(&unsorted),
        Err(LanFrameError::NotStrictlyAscending)
    ));
    assert!(matches!(
        encode_bucket_summary(&duplicate),
        Err(LanFrameError::NotStrictlyAscending)
    ));
    assert!(matches!(
        encode_bucket_summary(&negative),
        Err(LanFrameError::NegativeBucketId)
    ));
}

#[test]
fn request_round_trips_and_enforces_window_limits() -> TestResult {
    let request = LanBucketRequest {
        bucket_ids: vec![BASE_BUCKET, BASE_BUCKET + 3],
    };
    assert_eq!(
        decode_bucket_request(&encode_bucket_request(&request)?)?,
        request
    );
    let full = LanBucketRequest {
        bucket_ids: (0..LAN_BUCKET_MAX_WINDOW_BUCKETS)
            .map(|offset| BASE_BUCKET + offset)
            .collect(),
    };
    assert_eq!(decode_bucket_request(&encode_bucket_request(&full)?)?, full);
    let too_many = LanBucketRequest {
        bucket_ids: (0..=LAN_BUCKET_MAX_WINDOW_BUCKETS)
            .map(|offset| BASE_BUCKET + offset)
            .collect(),
    };
    assert!(matches!(
        encode_bucket_request(&too_many),
        Err(LanFrameError::TooManyEntries)
    ));
    let descending = LanBucketRequest {
        bucket_ids: vec![BASE_BUCKET + 1, BASE_BUCKET],
    };
    assert!(matches!(
        encode_bucket_request(&descending),
        Err(LanFrameError::NotStrictlyAscending)
    ));
    let negative = LanBucketRequest {
        bucket_ids: vec![-5],
    };
    assert!(matches!(
        encode_bucket_request(&negative),
        Err(LanFrameError::NegativeBucketId)
    ));
    Ok(())
}

#[test]
fn batch_enforces_event_limit_and_final_marker() -> TestResult {
    let full = LanEnvelopeBatch {
        envelopes: vec![SAMPLE_ENVELOPE.to_vec(); LAN_MAX_BATCH_EVENTS],
        is_final: false,
    };
    assert_eq!(decode_envelope_batch(&encode_envelope_batch(&full)?)?, full);
    let too_many = LanEnvelopeBatch {
        envelopes: vec![SAMPLE_ENVELOPE.to_vec(); LAN_MAX_BATCH_EVENTS + 1],
        is_final: false,
    };
    assert!(matches!(
        encode_envelope_batch(&too_many),
        Err(LanFrameError::TooManyEntries)
    ));
    let empty_final = LanEnvelopeBatch {
        envelopes: vec![],
        is_final: true,
    };
    assert_eq!(
        decode_envelope_batch(&encode_envelope_batch(&empty_final)?)?,
        empty_final
    );
    let empty_open = LanEnvelopeBatch {
        envelopes: vec![],
        is_final: false,
    };
    assert!(matches!(
        encode_envelope_batch(&empty_open),
        Err(LanFrameError::EmptyBatch)
    ));
    let blank_envelope = LanEnvelopeBatch {
        envelopes: vec![vec![]],
        is_final: true,
    };
    assert!(matches!(
        encode_envelope_batch(&blank_envelope),
        Err(LanFrameError::EmptyEnvelope)
    ));
    Ok(())
}

#[test]
fn ack_round_trips_and_limits_counts() -> TestResult {
    let ack = LanAck {
        accepted: vec![event_id(0x01)?, event_id(0x02)?],
        rejected_count: 3,
    };
    assert_eq!(decode_ack(&encode_ack(&ack)?)?, ack);
    let mut accepted = Vec::new();
    for fill in 0..=LAN_MAX_BATCH_EVENTS {
        accepted.push(event_id(u8::try_from(fill)?)?);
    }
    let too_many = LanAck {
        accepted,
        rejected_count: 0,
    };
    assert!(matches!(
        encode_ack(&too_many),
        Err(LanFrameError::TooManyEntries)
    ));
    let too_many_rejected = LanAck {
        accepted: vec![],
        rejected_count: u32::try_from(LAN_MAX_BATCH_EVENTS)? + 1,
    };
    assert!(matches!(
        encode_ack(&too_many_rejected),
        Err(LanFrameError::CountOutOfRange)
    ));
    Ok(())
}

#[test]
fn error_frame_round_trips_every_code_and_stays_small() -> TestResult {
    for code in LanErrorCode::ALL {
        for event in [None, Some(event_id(0x7E)?)] {
            let frame = LanError {
                code,
                event_id: event,
            };
            let wire = encode_error(&frame)?;
            assert!(wire.len() <= MAX_ERROR_FRAME_BYTES);
            assert_eq!(decode_error(&wire)?, frame);
        }
    }
    Ok(())
}

#[test]
fn every_decoder_rejects_garbage_bodies() {
    for body in GARBAGE_BODIES {
        assert!(decode_bucket_summary(body).is_err());
        assert!(decode_bucket_request(body).is_err());
        assert!(decode_envelope_batch(body).is_err());
        assert!(decode_ack(body).is_err());
        assert!(decode_error(body).is_err());
    }
}

#[test]
fn decoders_reject_trailing_and_truncated_bytes() -> TestResult {
    let summary = LanBucketSummary {
        entries: vec![digest(BASE_BUCKET, 0x11)],
    };
    let mut trailing = encode_bucket_summary(&summary)?;
    trailing.push(0x00);
    assert!(decode_bucket_summary(&trailing).is_err());
    let mut truncated = encode_bucket_summary(&summary)?;
    truncated.pop();
    assert!(decode_bucket_summary(&truncated).is_err());
    let ack = LanAck {
        accepted: vec![event_id(0x05)?],
        rejected_count: 0,
    };
    let mut ack_trailing = encode_ack(&ack)?;
    ack_trailing.push(0x00);
    assert!(decode_ack(&ack_trailing).is_err());
    Ok(())
}

// ------------------------------------------------- envelope ceiling and hostile decoding

use atago_client_engine::constants::{LAN_FRAME_SCHEMA_V1, LAN_MAX_ENVELOPE_BYTES};
use atago_core::cbor::{encode, CborValue};

const SCHEMA_V2: u64 = 2;
const UNKNOWN_FIELD_VALUE: u64 = 1;
const SAMPLE_FILL: u8 = 0xAB;

fn raw_summary(
    schema: u64,
    extra_field: bool,
    rows: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let hash = [0x11_u8; 32];
    let mut table = Vec::with_capacity(rows);
    for offset in 0..rows {
        table.push(vec![
            ("bucket_id", CborValue::Uint(u64::try_from(offset)? + 1)),
            ("hash", CborValue::Bytes(hash.as_slice())),
        ]);
    }
    let mut fields = vec![
        ("schema", CborValue::Uint(schema)),
        ("buckets", CborValue::MapList(table)),
    ];
    if extra_field {
        fields.push(("extra", CborValue::Uint(UNKNOWN_FIELD_VALUE)));
    }
    Ok(encode(&CborValue::Map(fields)).map_err(|_| LanFrameError::InvalidBody)?)
}

#[test]
fn summary_decoder_rejects_unknown_field_wrong_schema_and_overflow() -> TestResult {
    let control = decode_bucket_summary(&raw_summary(LAN_FRAME_SCHEMA_V1, false, 3)?)?;
    assert_eq!(control.entries.len(), 3);
    let full = decode_bucket_summary(&raw_summary(LAN_FRAME_SCHEMA_V1, false, window_len()?)?)?;
    assert_eq!(full.entries.len(), window_len()?);
    assert!(decode_bucket_summary(&raw_summary(LAN_FRAME_SCHEMA_V1, true, 3)?).is_err());
    assert!(decode_bucket_summary(&raw_summary(SCHEMA_V2, false, 3)?).is_err());
    assert!(matches!(
        decode_bucket_summary(&raw_summary(LAN_FRAME_SCHEMA_V1, false, window_len()? + 1)?),
        Err(LanFrameError::TooManyEntries)
    ));
    Ok(())
}

#[test]
fn batch_enforces_envelope_size_ceiling() -> TestResult {
    let at_limit = LanEnvelopeBatch {
        envelopes: vec![vec![SAMPLE_FILL; LAN_MAX_ENVELOPE_BYTES]],
        is_final: true,
    };
    assert_eq!(
        decode_envelope_batch(&encode_envelope_batch(&at_limit)?)?,
        at_limit
    );
    let oversized = vec![SAMPLE_FILL; LAN_MAX_ENVELOPE_BYTES + 1];
    let over = LanEnvelopeBatch {
        envelopes: vec![oversized.clone()],
        is_final: true,
    };
    assert!(matches!(
        encode_envelope_batch(&over),
        Err(LanFrameError::EnvelopeTooLarge)
    ));
    let raw = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(LAN_FRAME_SCHEMA_V1)),
        ("is_final", CborValue::Uint(1)),
        (
            "envelopes",
            CborValue::MapList(vec![vec![(
                "envelope",
                CborValue::Bytes(oversized.as_slice()),
            )]]),
        ),
    ]))
    .map_err(|_| LanFrameError::InvalidBody)?;
    assert!(decode_envelope_batch(&raw).is_err());
    Ok(())
}
