//! Raw event envelope as received from the network (SAD 4.5) and admit() check #1.
//!
//! The fields are plain byte slices: nothing is validated until `check_fixed_lengths`
//! runs. `payload` and `occurred_at` are added together with check #2.

use crate::constants::{ED25519_SIG_LEN, HASH_LEN, MLDSA65_SIG_LEN, UUID_LEN};
use crate::decision::RejectCode;

/// Envelope fields with a fixed length, before any validation.
#[derive(Debug, Clone, Copy)]
pub struct RawEnvelope<'a> {
    pub event_id: &'a [u8],
    pub device_id: &'a [u8],
    pub device_prev_hash: &'a [u8],
    pub sig_ed25519: &'a [u8],
    pub sig_mldsa65: &'a [u8],
    pub sig_actor_ed25519: &'a [u8],
    /// Present only for step-up events (SAD 4.5).
    pub sig_approver_ed25519: Option<&'a [u8]>,
    /// Present only for step-up events (SAD 4.5).
    pub approver_actor_id: Option<&'a [u8]>,
}

fn has_len(bytes: &[u8], expected: usize) -> bool {
    bytes.len() == expected
}

fn has_len_if_present(bytes: Option<&[u8]>, expected: usize) -> bool {
    bytes.is_none_or(|value| has_len(value, expected))
}

/// admit() check #1 (SAD section 5): fixed field lengths. Wrong length = MALFORMED.
/// Whether a step-up event must carry the approver fields is check #12, not this one.
pub fn check_fixed_lengths(envelope: &RawEnvelope<'_>) -> Result<(), RejectCode> {
    let all_ok = has_len(envelope.event_id, UUID_LEN)
        && has_len(envelope.device_id, UUID_LEN)
        && has_len(envelope.device_prev_hash, HASH_LEN)
        && has_len(envelope.sig_ed25519, ED25519_SIG_LEN)
        && has_len(envelope.sig_mldsa65, MLDSA65_SIG_LEN)
        && has_len(envelope.sig_actor_ed25519, ED25519_SIG_LEN)
        && has_len_if_present(envelope.sig_approver_ed25519, ED25519_SIG_LEN)
        && has_len_if_present(envelope.approver_actor_id, UUID_LEN);
    if all_ok {
        Ok(())
    } else {
        Err(RejectCode::Malformed)
    }
}
