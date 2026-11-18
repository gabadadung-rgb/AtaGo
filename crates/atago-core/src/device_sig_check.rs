//! admit() check #4, device Ed25519 signature (SAD 4.2, section 5; ADR-0014).
//!
//! The signed message is the full device preimage (K1): not `event_hash`, not a hash of it.
//! Pure function: no SQL, no network, no clock.

use crate::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN};
use crate::decision::RejectCode;
use crate::ids::{DeviceId, EventId, Hash32};
use crate::preimage::device_preimage;
use crate::signature::verify_ed25519;

/// admit() check #4. An invalid public key and a bad signature are both
/// `BAD_DEVICE_SIG`: section 5 offers no other reject code at this position (ADR-0014).
/// Field lengths are already guaranteed by check #1.
pub fn check_device_signature(
    device_public_key: &[u8; ED25519_PUBKEY_LEN],
    device_id: &DeviceId,
    event_id: &EventId,
    device_prev_hash: &Hash32,
    occurred_at_micros: i64,
    payload: &[u8],
    sig_ed25519: &[u8; ED25519_SIG_LEN],
) -> Result<(), RejectCode> {
    let message = device_preimage(
        device_id,
        event_id,
        device_prev_hash,
        occurred_at_micros,
        payload,
    );
    verify_ed25519(device_public_key, &message, sig_ed25519).map_err(|_| RejectCode::BadDeviceSig)
}
