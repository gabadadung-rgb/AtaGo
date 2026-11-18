//! Actor registry record as seen by `admit()` (SAD section 5 inputs, 7.5 `actors`).
//!
//! Binds an actor id to the Ed25519 public key that check #6 verifies against. The caller looks
//! the record up by the `actor_id` of the payload; `admit()` re-checks the binding (ADR-0029).
// TODO(spec): actor status (SAD 7.5 `actors.status`) and the reject code for an unknown actor
// are not defined by the SAD yet (ADR-0029).

use crate::constants::ED25519_PUBKEY_LEN;
use crate::ids::ActorId;

/// An actor registered in the tenant, looked up by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActorRecord {
    pub actor_id: ActorId,
    pub ed25519_pub: [u8; ED25519_PUBKEY_LEN],
}
