//! Reads the few fields LAN sync needs from a stored deterministic CBOR envelope (SAD 4.5,
//! ADR-0142).
//!
//! Pure function: no I/O. It does NOT verify signatures or chains (Fase 12A Tahap B3); it only
//! extracts `event_id`, `device_id`, `occurred_at`, and the digest of the three signatures.

use crate::lan_bucket::event_sig_digest;
use atago_core::cbor::{decode_deterministic, CborValue};
use atago_core::constants::{
    ED25519_SIG_LEN, HASH_LEN, KEY_DEVICE_ID, KEY_EVENT_ID, KEY_OCCURRED_AT, KEY_SIG_ACTOR_ED25519,
    KEY_SIG_ED25519, KEY_SIG_MLDSA65, MLDSA65_SIG_LEN,
};
use atago_core::ids::{DeviceId, EventId};
use std::fmt;

/// Fields read from one envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerEnvelopeFields {
    pub event_id: EventId,
    pub device_id: DeviceId,
    pub occurred_at_us: i64,
    pub sig_digest: [u8; HASH_LEN],
}

/// Structured failures for invalid envelopes (fail-closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerEnvelopeError {
    MalformedEnvelope,
    InvalidTimestamp,
}

impl fmt::Display for PeerEnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::MalformedEnvelope => "Isi amplop event belum sesuai bentuk yang diharapkan.",
            Self::InvalidTimestamp => {
                "Waktu pada amplop event tidak valid dan tidak dapat diproses."
            }
        };
        f.write_str(text)
    }
}

impl std::error::Error for PeerEnvelopeError {}

fn field<'e, 'v>(entries: &'e [(&'v str, CborValue<'v>)], key: &str) -> Option<&'e CborValue<'v>> {
    entries
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, value)| value)
}

fn bytes_field<'v>(
    entries: &[(&'v str, CborValue<'v>)],
    key: &str,
) -> Result<&'v [u8], PeerEnvelopeError> {
    match field(entries, key) {
        Some(CborValue::Bytes(bytes)) => Ok(*bytes),
        _ => Err(PeerEnvelopeError::MalformedEnvelope),
    }
}

fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], PeerEnvelopeError> {
    <[u8; N]>::try_from(bytes).map_err(|_| PeerEnvelopeError::MalformedEnvelope)
}

/// Extracts the LAN sync fields from deterministic CBOR envelope bytes.
pub fn parse_peer_envelope(envelope_cbor: &[u8]) -> Result<PeerEnvelopeFields, PeerEnvelopeError> {
    let value =
        decode_deterministic(envelope_cbor).map_err(|_| PeerEnvelopeError::MalformedEnvelope)?;
    let CborValue::Map(entries) = &value else {
        return Err(PeerEnvelopeError::MalformedEnvelope);
    };
    let event_id = EventId::try_from_slice(bytes_field(entries, KEY_EVENT_ID)?)
        .map_err(|_| PeerEnvelopeError::MalformedEnvelope)?;
    let device_id = DeviceId::try_from_slice(bytes_field(entries, KEY_DEVICE_ID)?)
        .map_err(|_| PeerEnvelopeError::MalformedEnvelope)?;
    let occurred_at_us = match field(entries, KEY_OCCURRED_AT) {
        Some(CborValue::Uint(raw)) => {
            i64::try_from(*raw).map_err(|_| PeerEnvelopeError::InvalidTimestamp)?
        }
        _ => return Err(PeerEnvelopeError::MalformedEnvelope),
    };
    let sig_ed25519 = fixed::<ED25519_SIG_LEN>(bytes_field(entries, KEY_SIG_ED25519)?)?;
    let sig_mldsa65 = fixed::<MLDSA65_SIG_LEN>(bytes_field(entries, KEY_SIG_MLDSA65)?)?;
    let sig_actor = fixed::<ED25519_SIG_LEN>(bytes_field(entries, KEY_SIG_ACTOR_ED25519)?)?;
    Ok(PeerEnvelopeFields {
        event_id,
        device_id,
        occurred_at_us,
        sig_digest: event_sig_digest(&sig_ed25519, &sig_mldsa65, &sig_actor),
    })
}
