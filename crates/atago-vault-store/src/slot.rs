//! One 4096-byte slot of `pin_state.bin` (ADR-0066 F1). Pure, no I/O.
//!
//! Layout (bytes 0..4096):
//!   0..8     magic  b"ATAGOPIN"
//!   8..9     version
//!   9..17    seq u64 BE
//!   17..18   failures u8
//!   18..50   BLAKE3(domain || header[0..18])
//!   50..4096 padding 0x00

use blake3::Hasher;

use crate::constants::{
    HASH_DOMAIN, INITIAL_SEQ, SLOT_HASH_LEN, SLOT_HEADER_LEN, SLOT_MAGIC, SLOT_STRIDE,
    SLOT_TOTAL_LEN, SLOT_VERSION,
};

/// Decoded slot contents. `seq` starts at `INITIAL_SEQ` (F1.4) and increases monotonically.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slot {
    pub seq: u64,
    pub failures: u8,
}

impl Slot {
    /// First slot written to a fresh file (F1.4).
    pub fn initial(failures: u8) -> Self {
        Self {
            seq: INITIAL_SEQ,
            failures,
        }
    }

    /// Slot that supersedes `previous`. Saturating on overflow so a damaged `seq` never wraps.
    pub fn next_after(previous: Self, failures: u8) -> Self {
        Self {
            seq: previous.seq.saturating_add(1),
            failures,
        }
    }

    /// Serialises the slot. Padding bytes are zero.
    pub fn encode(self) -> [u8; SLOT_STRIDE] {
        let header = self.encode_header();
        let tag = hash_header(&header);
        let mut out = [0u8; SLOT_STRIDE];
        let (head_part, rest) = out.split_at_mut(SLOT_HEADER_LEN);
        head_part.copy_from_slice(&header);
        let (tag_part, _padding) = rest.split_at_mut(SLOT_HASH_LEN);
        tag_part.copy_from_slice(&tag);
        out
    }

    /// Returns `Some` only when magic, version and hash all match (F2).
    pub fn decode(raw: &[u8; SLOT_STRIDE]) -> Option<Self> {
        let bytes: &[u8] = raw.as_slice();
        let header: &[u8] = bytes.get(0..SLOT_HEADER_LEN)?;
        let magic: [u8; 8] = header.get(0..8)?.try_into().ok()?;
        if magic != SLOT_MAGIC {
            return None;
        }
        if *header.get(8)? != SLOT_VERSION {
            return None;
        }
        let seq_bytes: [u8; 8] = header.get(9..17)?.try_into().ok()?;
        let failures = *header.get(17)?;
        let expected = hash_header(header);
        let actual: [u8; SLOT_HASH_LEN] = bytes
            .get(SLOT_HEADER_LEN..SLOT_TOTAL_LEN)?
            .try_into()
            .ok()?;
        if expected != actual {
            return None;
        }
        Some(Self {
            seq: u64::from_be_bytes(seq_bytes),
            failures,
        })
    }

    fn encode_header(self) -> [u8; SLOT_HEADER_LEN] {
        let mut header = [0u8; SLOT_HEADER_LEN];
        let (magic_part, rest) = header.split_at_mut(8);
        magic_part.copy_from_slice(&SLOT_MAGIC);
        let (version_part, rest) = rest.split_at_mut(1);
        version_part.copy_from_slice(&[SLOT_VERSION]);
        let (seq_part, rest) = rest.split_at_mut(8);
        seq_part.copy_from_slice(&self.seq.to_be_bytes());
        let (failure_part, _) = rest.split_at_mut(1);
        failure_part.copy_from_slice(&[self.failures]);
        header
    }
}

fn hash_header(header: &[u8]) -> [u8; SLOT_HASH_LEN] {
    let mut hasher = Hasher::new();
    hasher.update(HASH_DOMAIN);
    hasher.update(header);
    *hasher.finalize().as_bytes()
}

const _: () = assert!(SLOT_TOTAL_LEN <= SLOT_STRIDE);

#[cfg(test)]
#[allow(clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn valid_slot() -> [u8; SLOT_STRIDE] {
        Slot {
            seq: 7,
            failures: 3,
        }
        .encode()
    }

    #[test]
    fn encode_starts_with_magic_version_seq_failures() {
        let raw = valid_slot();
        assert_eq!(&raw[0..8], &SLOT_MAGIC);
        assert_eq!(raw[8], SLOT_VERSION);
        assert_eq!(&raw[9..17], &7u64.to_be_bytes());
        assert_eq!(raw[17], 3);
        assert!(raw[SLOT_TOTAL_LEN..].iter().all(|b| *b == 0));
    }

    #[test]
    fn decode_roundtrip() {
        let decoded = Slot::decode(&valid_slot()).expect("valid");
        assert_eq!(
            decoded,
            Slot {
                seq: 7,
                failures: 3
            }
        );
    }

    #[test]
    fn decode_rejects_bad_magic() {
        let mut raw = valid_slot();
        raw[0] ^= 0xFF;
        assert!(Slot::decode(&raw).is_none());
    }

    #[test]
    fn decode_rejects_bad_version() {
        let mut raw = valid_slot();
        raw[8] = SLOT_VERSION.wrapping_add(1);
        assert!(Slot::decode(&raw).is_none());
    }

    #[test]
    fn decode_rejects_bad_hash() {
        let mut raw = valid_slot();
        raw[SLOT_HEADER_LEN] ^= 0xFF;
        assert!(Slot::decode(&raw).is_none());
    }

    #[test]
    fn decode_rejects_damaged_failures() {
        let mut raw = valid_slot();
        raw[17] = raw[17].wrapping_add(1);
        assert!(Slot::decode(&raw).is_none());
    }

    #[test]
    fn next_after_increments_and_saturates() {
        let s = Slot {
            seq: 5,
            failures: 1,
        };
        assert_eq!(Slot::next_after(s, 2).seq, 6);
        let max = Slot {
            seq: u64::MAX,
            failures: 0,
        };
        assert_eq!(Slot::next_after(max, 0).seq, u64::MAX);
    }

    #[test]
    fn initial_uses_initial_seq() {
        assert_eq!(Slot::initial(0).seq, INITIAL_SEQ);
    }
}
