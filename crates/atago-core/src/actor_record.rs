//! Actor registry record as seen by `admit()` (SAD section 5 inputs, 7.5 `actors`).
//!
//! Binds an actor id to the Ed25519 public key that check #6 verifies against and carries the
//! registry status enforced at checks #11 and #12 (ADR-0029, ADR-0117).
// TODO(spec): the reject code for an unknown actor (`BAD_ACTOR_SIG`) is provisional (ADR-0029).

use crate::constants::ED25519_PUBKEY_LEN;
use crate::ids::ActorId;

/// Registry status of an actor in `actors.status` (SAD 7.5; ADR-0117).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorStatus {
    Active,
    Suspended,
    Revoked,
}

/// An actor registered in the tenant, looked up by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActorRecord {
    pub actor_id: ActorId,
    pub ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    pub status: ActorStatus,
}
