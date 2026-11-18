//! admit() check #6, actor Ed25519 signature (SAD 4.5, section 5; ADR-0015).
//!
//! The actor signs the same device preimage as the device (SAD 4.5), so a person and a
//! machine are bound to the same bytes. Pure function: no SQL, no network, no clock.

use crate::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN};
use crate::decision::RejectCode;
use crate::ids::{DeviceId, EventId, Hash32};
use crate::preimage::device_preimage;
use crate::signature::verify_ed25519;

/// admit() check #6. An invalid public key and a bad signature are both
/// `BAD_ACTOR_SIG`: section 5 offers no other reject code at this position (ADR-0015).
/// Field lengths are already guaranteed by check #1. The caller supplies the actor key.
pub fn check_actor_signature(
    actor_public_key: &[u8; ED25519_PUBKEY_LEN],
    device_id: &DeviceId,
    event_id: &EventId,
    device_prev_hash: &Hash32,
    occurred_at_micros: i64,
    payload: &[u8],
    sig_actor_ed25519: &[u8; ED25519_SIG_LEN],
) -> Result<(), RejectCode> {
    let message = device_preimage(
        device_id,
        event_id,
        device_prev_hash,
        occurred_at_micros,
        payload,
    );
    verify_ed25519(actor_public_key, &message, sig_actor_ed25519)
        .map_err(|_| RejectCode::BadActorSig)
}
