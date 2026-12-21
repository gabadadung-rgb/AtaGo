//! Pure PII side-channel envelope (RFC `party-pii-sidechannel-v1`, Addendum H5-beta B.1, B.2).
//!
//! No RNG, no OS clock (time arrives as `clock_now_us`), no SQL, no network. The envelope never
//! passes through the ledger admission path and never touches the device hash chain.

pub mod consts;
pub mod decode;
pub mod encode;
pub mod merge;
pub mod padding;
pub mod reject;
pub mod tombstone;
pub mod types;
pub mod verify;

pub use consts::PII_BUCKET_SIZES;
pub use decode::decode_envelope;
pub use encode::{encode_envelope, envelope_hash, envelope_preimage};
pub use merge::{merge, MergeOutcome, PartyState};
pub use padding::{frame_envelope, unframe_envelope};
pub use reject::PiiRejectCode;
pub use tombstone::{
    decode_tombstone, encode_tombstone, tombstone_preimage, verify_tombstone, PiiTombstone,
    VerifiedTombstone,
};
pub use types::{PiiBody, PiiEnvelope, PiiOp, VerifiedPii};
pub use verify::{
    verify, PiiActor, PiiCert, PiiChannel, PiiDevice, PiiServerKey, PiiTrust, ServerKeyState,
};
