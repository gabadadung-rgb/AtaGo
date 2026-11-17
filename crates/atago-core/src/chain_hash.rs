//! Server chain hash (SAD 4.3): BLAKE3, 32-byte output, over the chain preimage.

use crate::ids::Hash32;

pub fn compute_event_hash(chain_preimage: &[u8]) -> Hash32 {
    Hash32::from_bytes(*blake3::hash(chain_preimage).as_bytes())
}
