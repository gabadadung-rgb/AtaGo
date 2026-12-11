//! AtaGO Zstd dictionary frame codec (SAD v0.5.0 §0.0, §6.1, §7.1; ADR-0164 K2-β).
//!
//! Frame layout: `AGZ\x01` || `dict_id: u32_le` || `uncompressed_len: u32_le` || zstd frame.
//! Any input not starting with `AGZ\x01` is treated as a plain zstd frame.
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

mod codec;
mod dicts;
mod error;
mod header;

pub use codec::{
    compress_zstd_dict_or_plain, decompress_zstd_dict_or_plain_bounded,
    FRAME_ABSOLUTE_MAX_UNCOMPRESSED_BYTES,
};
pub use dicts::{negotiate_dict_id, supported_dict_ids, ZstdDict, DICT_ID_V1, ZSTD_DICTS};
pub use error::FrameError;

/// Magic prefix of a dictionary-compressed frame.
pub const FRAME_MAGIC: [u8; 4] = *b"AGZ\x01";

/// Reserved dictionary id; never valid on the wire.
pub const DICT_ID_RESERVED: u32 = 0;

/// Upper bound on dictionary ids in one advertised or parsed peer list (ADR-0164 §10).
pub const MAX_DICT_ID_LIST_LEN: usize = 64;

pub(crate) const MAGIC_FIELD_LEN: usize = FRAME_MAGIC.len();
pub(crate) const DICT_ID_FIELD_LEN: usize = core::mem::size_of::<u32>();
pub(crate) const UNCOMPRESSED_LEN_FIELD_LEN: usize = core::mem::size_of::<u32>();

/// Total header length in bytes (12).
pub const FRAME_HEADER_LEN: usize =
    MAGIC_FIELD_LEN + DICT_ID_FIELD_LEN + UNCOMPRESSED_LEN_FIELD_LEN;
