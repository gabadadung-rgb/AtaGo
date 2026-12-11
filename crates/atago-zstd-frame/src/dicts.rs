//! Dictionary registry and sender-side negotiation (SAD v0.5.0 §6.1, §7.1).

use crate::error::FrameError;
use crate::DICT_ID_RESERVED;

/// Picks the highest dictionary id supported by both sides.
///
/// `None` means the sender must fall back to plain zstd. The reserved id is
/// never selected. `peer` may come from the network; callers must bound its
/// length while parsing (β3/β4).
pub fn negotiate_dict_id(mine: &[u32], peer: &[u32]) -> Option<u32> {
    mine.iter()
        .copied()
        .filter(|id| *id != DICT_ID_RESERVED && peer.contains(id))
        .max()
}

/// Wire registry id of dictionary v1.
pub const DICT_ID_V1: u32 = 1;

/// One registered dictionary. Released ids are never reused or removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZstdDict {
    pub id: u32,
    pub bytes: &'static [u8],
}

/// Dictionary v1 bytes (trained by scripts/train_zstd_dict_v1.sh; hash locked by tests).
const DICT_V1_BYTES: &[u8] = include_bytes!("../assets/dict_v1.bin");

/// Dictionary registry. Old entries stay so long-offline devices can still sync.
pub static ZSTD_DICTS: &[ZstdDict] = &[ZstdDict {
    id: DICT_ID_V1,
    bytes: DICT_V1_BYTES,
}];

/// Dictionary ids this build can decode, in registry order.
pub fn supported_dict_ids() -> Vec<u32> {
    ZSTD_DICTS.iter().map(|dict| dict.id).collect()
}

/// Returns the registered dictionary bytes for `dict_id`.
pub(crate) fn dict_bytes(dict_id: u32) -> Result<&'static [u8], FrameError> {
    if dict_id == DICT_ID_RESERVED {
        return Err(FrameError::ReservedDictId);
    }
    ZSTD_DICTS
        .iter()
        .find(|dict| dict.id == dict_id)
        .map(|dict| dict.bytes)
        .ok_or(FrameError::UnknownDict(dict_id))
}
