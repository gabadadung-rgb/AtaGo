//! admit() check #5, device ML-DSA-65 signature (SAD section 5; ADR-0035).
//!
//! The signed message is the same full device preimage as check #4 (SAD 4.5). Pure function:
//! no SQL, no network, no clock. Called by `check_device_stage` (ADR-0036).

use crate::constants::{MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN};
use crate::decision::RejectCode;
use crate::ids::{DeviceId, EventId, Hash32};
use crate::mldsa_signature::verify_mldsa65;
use crate::preimage::device_preimage;

/// admit() check #5. Every failure (degenerate key, undecodable key, bad signature) is
/// `BAD_DEVICE_SIG`: section 5 offers no other reject code at this position (ADR-0035 item 4).
/// Field lengths are already guaranteed by check #1.
pub fn check_device_mldsa_signature(
    device_mldsa_public_key: &[u8; MLDSA65_PUBKEY_LEN],
    device_id: &DeviceId,
    event_id: &EventId,
    device_prev_hash: &Hash32,
    occurred_at_micros: i64,
    payload: &[u8],
    sig_mldsa65: &[u8; MLDSA65_SIG_LEN],
) -> Result<(), RejectCode> {
    let message = device_preimage(
        device_id,
        event_id,
        device_prev_hash,
        occurred_at_micros,
        payload,
    );
    verify_mldsa65(device_mldsa_public_key, &message, sig_mldsa65)
        .map_err(|_| RejectCode::BadDeviceSig)
}
