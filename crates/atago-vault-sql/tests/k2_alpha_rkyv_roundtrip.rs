//! K2-alpha step 1: rkyv 0.8 smoke tests (ADR-0164).
//!
//! Proves: explicit little-endian archived primitives, validated zero-copy
//! access through `rkyv::access` (feature `bytecheck`), and rejection of
//! truncated or invalid archives. No `unsafe`, no `access_unchecked`.
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::fallible_impl_from
)]

use rkyv::rancor::Error;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Archived, Deserialize, Serialize};

#[derive(Archive, Serialize, Deserialize, Debug)]
struct Probe {
    signed: i64,
    unsigned: u64,
}

#[derive(Archive, Serialize, Deserialize, Debug)]
struct FlagProbe {
    active: bool,
}

/// Byte value that is never a valid archived `bool` (only 0 and 1 are valid).
const INVALID_BOOL_BYTE: u8 = 2;

#[test]
fn aligned_vec_is_usable() {
    let mut v: AlignedVec = AlignedVec::new();
    v.extend_from_slice(b"probe");
    assert_eq!(v.as_slice(), b"probe");
}

#[test]
fn roundtrip_le_fields() -> Result<(), Box<dyn std::error::Error>> {
    let orig = Probe {
        signed: -42_i64,
        unsigned: 10_000_u64,
    };
    let bytes = rkyv::to_bytes::<Error>(&orig)?;
    let back = rkyv::access::<Archived<Probe>, Error>(&bytes)?;
    assert_eq!(back.signed.to_native(), -42_i64);
    assert_eq!(back.unsigned.to_native(), 10_000_u64);
    Ok(())
}

#[test]
fn serialized_primitive_bytes_are_little_endian() -> Result<(), Box<dyn std::error::Error>> {
    let orig = Probe {
        signed: 0x0102_0304_0506_0708_i64,
        unsigned: 0x1112_1314_1516_1718_u64,
    };
    let bytes = rkyv::to_bytes::<Error>(&orig)?;
    let le_signed = [0x08u8, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01];
    let le_unsigned = [0x18u8, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11];
    assert!(
        bytes.windows(8).any(|w| w == le_signed),
        "signed i64 not LE"
    );
    assert!(
        bytes.windows(8).any(|w| w == le_unsigned),
        "unsigned u64 not LE"
    );
    Ok(())
}

#[test]
fn access_rejects_truncated_archive() -> Result<(), Box<dyn std::error::Error>> {
    let orig = Probe {
        signed: 7_i64,
        unsigned: 7_u64,
    };
    let bytes = rkyv::to_bytes::<Error>(&orig)?;
    let short_len = bytes.len().checked_sub(1).ok_or("archive is empty")?;
    let truncated = bytes.get(..short_len).ok_or("cannot slice archive")?;
    assert!(rkyv::access::<Archived<Probe>, Error>(truncated).is_err());
    Ok(())
}

#[test]
fn access_rejects_invalid_bool_byte() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = rkyv::to_bytes::<Error>(&FlagProbe { active: true })?;
    assert!(rkyv::access::<Archived<FlagProbe>, Error>(&bytes).is_ok());
    let mut corrupt: AlignedVec = AlignedVec::new();
    corrupt.extend_from_slice(&bytes);
    let flag = corrupt
        .iter_mut()
        .rev()
        .find(|b| **b == 1)
        .ok_or("archived bool byte not found")?;
    *flag = INVALID_BOOL_BYTE;
    assert!(rkyv::access::<Archived<FlagProbe>, Error>(&corrupt).is_err());
    Ok(())
}
