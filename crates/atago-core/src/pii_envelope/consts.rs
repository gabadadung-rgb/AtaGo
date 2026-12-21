//! Wire constants of the PII envelope and tombstone (closed `PII_SIDECHANNEL` key set).

use crate::constants::MAX_CLOCK_DRIFT_MICROS;

/// Domain-separation prefix of the envelope preimage (13 bytes).
pub const PII_PREIMAGE_PREFIX: &[u8] = b"ATAGO_PII_V1:";
/// Domain-separation prefix of the server tombstone preimage (23 bytes).
pub const PII_TOMBSTONE_PREFIX: &[u8] = b"ATAGO_PII_TOMBSTONE_V1:";
pub const PII_SCHEMA_V1: u8 = 1;
pub const OP_UPSERT: u8 = 1;
pub const OP_ERASE: u8 = 2;
pub const PARTY_KIND_CUSTOMER: u64 = 1;
pub const NONCE_LEN: usize = 16;
pub const MAX_DISPLAY_NAME_BYTES: usize = 128;
pub const MAX_CONTACT_PHONE_BYTES: usize = 32;
/// Fixed wire bucket sizes (`u16 BE len || CBOR || 0x00*`).
pub const PII_BUCKET_SIZES: [usize; 5] = [256, 512, 1024, 2048, 4096];
pub const MAX_FRAME_BYTES: usize = 4096;
pub const FRAME_LEN_PREFIX: usize = 2;
/// Local sanity bound for a decoded tombstone (envelope + server proof).
pub const MAX_TOMBSTONE_BYTES: usize = 8192;
pub const ENVELOPE_ROOT_KEY_COUNT: usize = 11;
pub const TOMBSTONE_ROOT_KEY_COUNT: usize = 8;
/// Live drift window, inclusive: 15 minutes in microseconds.
pub const PII_MAX_DRIFT_US: i64 = MAX_CLOCK_DRIFT_MICROS as i64;

pub const KEY_SCHEMA: &str = "schema";
pub const KEY_OP: &str = "op";
pub const KEY_TENANT_ID: &str = "tenant_id";
pub const KEY_DEVICE_ID: &str = "device_id";
pub const KEY_ACTOR_ID: &str = "actor_id";
pub const KEY_PARTY_REF: &str = "party_ref";
pub const KEY_NONCE_128: &str = "nonce_128";
pub const KEY_OCCURRED_AT: &str = "occurred_at";
pub const KEY_BODY: &str = "body";
pub const KEY_SIG_DEVICE: &str = "sig_device_ed25519";
pub const KEY_SIG_ACTOR: &str = "sig_actor_ed25519";
pub const KEY_PARTY_KIND: &str = "party_kind";
pub const KEY_DISPLAY_NAME: &str = "display_name";
pub const KEY_CONTACT_PHONE: &str = "contact_phone";
pub const KEY_ERASE_ENVELOPE_HASH: &str = "erase_envelope_hash";
pub const KEY_ERASED_AT: &str = "erased_at";
pub const KEY_SERVER_KEY_ID: &str = "server_key_id";
pub const KEY_ERASE_ENVELOPE_CBOR: &str = "erase_envelope_cbor";
pub const KEY_SIG_SERVER: &str = "sig_server_ed25519";
