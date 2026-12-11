//! 12-byte `AGZ\x01` frame header: magic || dict_id u32_le || uncompressed_len u32_le.

use crate::error::FrameError;
use crate::{
    DICT_ID_FIELD_LEN, DICT_ID_RESERVED, FRAME_MAGIC, MAGIC_FIELD_LEN, UNCOMPRESSED_LEN_FIELD_LEN,
};

/// Parsed frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FrameHeader {
    pub(crate) dict_id: u32,
    pub(crate) uncompressed_len: u32,
}

/// Returns true when `input` starts with the dictionary frame magic.
pub(crate) fn is_dict_frame(input: &[u8]) -> bool {
    input.starts_with(&FRAME_MAGIC)
}

/// Appends the encoded header to `out`.
pub(crate) fn write_header(out: &mut Vec<u8>, header: FrameHeader) {
    out.extend_from_slice(&FRAME_MAGIC);
    out.extend_from_slice(&header.dict_id.to_le_bytes());
    out.extend_from_slice(&header.uncompressed_len.to_le_bytes());
}

/// Parses the header and returns it with the remaining zstd frame bytes.
pub(crate) fn read_header(input: &[u8]) -> Result<(FrameHeader, &[u8]), FrameError> {
    let (magic, rest) = input
        .split_first_chunk::<MAGIC_FIELD_LEN>()
        .ok_or(FrameError::Truncated)?;
    if *magic != FRAME_MAGIC {
        return Err(FrameError::BadMagic);
    }
    let (dict_raw, rest) = rest
        .split_first_chunk::<DICT_ID_FIELD_LEN>()
        .ok_or(FrameError::Truncated)?;
    let (len_raw, body) = rest
        .split_first_chunk::<UNCOMPRESSED_LEN_FIELD_LEN>()
        .ok_or(FrameError::Truncated)?;
    let dict_id = u32::from_le_bytes(*dict_raw);
    if dict_id == DICT_ID_RESERVED {
        return Err(FrameError::ReservedDictId);
    }
    let header = FrameHeader {
        dict_id,
        uncompressed_len: u32::from_le_bytes(*len_raw),
    };
    Ok((header, body))
}

#[cfg(test)]
mod tests {
    use super::{is_dict_frame, read_header, write_header, FrameHeader};
    use crate::{FrameError, FRAME_HEADER_LEN};

    const ZSTD_MAGIC_LE: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
    const VALID: [u8; 12] = [0x41, 0x47, 0x5A, 0x01, 1, 0, 0, 0, 4, 3, 2, 1];

    #[test]
    fn header_len_is_twelve() {
        assert_eq!(FRAME_HEADER_LEN, 12);
    }

    #[test]
    fn write_header_matches_literal_vector() {
        let mut out = Vec::new();
        write_header(
            &mut out,
            FrameHeader {
                dict_id: 1,
                uncompressed_len: 0x0102_0304,
            },
        );
        assert_eq!(out, VALID.to_vec());
    }

    #[test]
    fn read_header_round_trip_returns_body() {
        let header = FrameHeader {
            dict_id: 7,
            uncompressed_len: 3,
        };
        let mut buf = Vec::new();
        write_header(&mut buf, header);
        buf.extend_from_slice(b"xyz");
        assert_eq!(read_header(&buf), Ok((header, &b"xyz"[..])));
    }

    #[test]
    fn read_header_rejects_bad_magic() {
        let input = [0x28, 0xB5, 0x2F, 0xFD, 1, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(read_header(&input), Err(FrameError::BadMagic));
    }

    #[test]
    fn read_header_rejects_every_truncation() {
        for n in 0..FRAME_HEADER_LEN {
            let result = VALID.get(..n).map(read_header);
            assert_eq!(
                result,
                Some(Err(FrameError::Truncated)),
                "prefix length {n}"
            );
        }
    }

    #[test]
    fn read_header_rejects_reserved_dict_id() {
        let input = [0x41, 0x47, 0x5A, 0x01, 0, 0, 0, 0, 5, 0, 0, 0];
        assert_eq!(read_header(&input), Err(FrameError::ReservedDictId));
    }

    #[test]
    fn is_dict_frame_detects_magic() {
        assert!(is_dict_frame(&VALID));
    }

    #[test]
    fn is_dict_frame_rejects_plain_zstd_magic() {
        assert!(!is_dict_frame(&ZSTD_MAGIC_LE));
    }
}
