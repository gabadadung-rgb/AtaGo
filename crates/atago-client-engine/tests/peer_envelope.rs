//! Peer envelope field reader contract tests (SAD 4.5, ADR-0142).

use atago_client_engine::lan_bucket::event_sig_digest;
use atago_client_engine::peer_envelope::{parse_peer_envelope, PeerEnvelopeError};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    KEY_APPROVER_ACTOR_ID, KEY_DEVICE_ID, KEY_DEVICE_PREV_HASH, KEY_EVENT_ID, KEY_OCCURRED_AT,
    KEY_PAYLOAD, KEY_SIG_ACTOR_ED25519, KEY_SIG_APPROVER_ED25519, KEY_SIG_ED25519, KEY_SIG_MLDSA65,
};
use atago_core::error::DomainError;
use atago_core::ids::{DeviceId, EventId};

struct Parts {
    event: Vec<u8>,
    device: Vec<u8>,
    occurred: u64,
    ed: Vec<u8>,
    ml: Vec<u8>,
    actor: Vec<u8>,
}

impl Parts {
    fn valid() -> Self {
        Self {
            event: vec![0x61; 16],
            device: vec![0x51; 16],
            occurred: 1_800_000_000_000_000,
            ed: vec![0x01; 64],
            ml: vec![0x02; 3309],
            actor: vec![0x03; 64],
        }
    }

    fn build<'a>(
        &'a self,
        skip: &str,
        extra: Vec<(&'static str, CborValue<'a>)>,
    ) -> Result<Vec<u8>, DomainError> {
        let mut fields = vec![
            (KEY_EVENT_ID, CborValue::Bytes(&self.event)),
            (KEY_DEVICE_ID, CborValue::Bytes(&self.device)),
            (KEY_DEVICE_PREV_HASH, CborValue::Bytes(&[0u8; 32])),
            (KEY_OCCURRED_AT, CborValue::Uint(self.occurred)),
            (KEY_PAYLOAD, CborValue::Bytes(&[0xa0])),
            (KEY_SIG_ED25519, CborValue::Bytes(&self.ed)),
            (KEY_SIG_MLDSA65, CborValue::Bytes(&self.ml)),
            (KEY_SIG_ACTOR_ED25519, CborValue::Bytes(&self.actor)),
        ];
        fields.retain(|(key, _)| *key != skip);
        fields.extend(extra);
        encode(&CborValue::Map(fields))
    }
}

#[test]
fn reads_the_fields_lan_sync_needs() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = Parts::valid().build("", vec![])?;
    let got = parse_peer_envelope(&bytes)?;
    assert_eq!(got.event_id, EventId::from_bytes([0x61; 16]));
    assert_eq!(got.device_id, DeviceId::from_bytes([0x51; 16]));
    assert_eq!(got.occurred_at_us, 1_800_000_000_000_000);
    assert_eq!(
        got.sig_digest,
        event_sig_digest(&[0x01; 64], &[0x02; 3309], &[0x03; 64])
    );
    Ok(())
}

#[test]
fn step_up_fields_are_ignored_by_the_digest() -> Result<(), Box<dyn std::error::Error>> {
    let parts = Parts::valid();
    let approver_id = [0x71u8; 16];
    let approver_sig = [0x72u8; 64];
    let bytes = parts.build(
        "",
        vec![
            (KEY_APPROVER_ACTOR_ID, CborValue::Bytes(&approver_id)),
            (KEY_SIG_APPROVER_ED25519, CborValue::Bytes(&approver_sig)),
        ],
    )?;
    let got = parse_peer_envelope(&bytes)?;
    assert_eq!(
        got.sig_digest,
        event_sig_digest(&[0x01; 64], &[0x02; 3309], &[0x03; 64])
    );
    Ok(())
}

#[test]
fn rejects_wrong_signature_length() -> Result<(), Box<dyn std::error::Error>> {
    let mut parts = Parts::valid();
    parts.ed = vec![0x01; 63];
    let bytes = parts.build("", vec![])?;
    assert_eq!(
        parse_peer_envelope(&bytes),
        Err(PeerEnvelopeError::MalformedEnvelope)
    );
    Ok(())
}

#[test]
fn rejects_wrong_event_id_length() -> Result<(), Box<dyn std::error::Error>> {
    let mut parts = Parts::valid();
    parts.event = vec![0x61; 15];
    let bytes = parts.build("", vec![])?;
    assert_eq!(
        parse_peer_envelope(&bytes),
        Err(PeerEnvelopeError::MalformedEnvelope)
    );
    Ok(())
}

#[test]
fn rejects_missing_required_field() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = Parts::valid().build(KEY_SIG_ACTOR_ED25519, vec![])?;
    assert_eq!(
        parse_peer_envelope(&bytes),
        Err(PeerEnvelopeError::MalformedEnvelope)
    );
    Ok(())
}

#[test]
fn rejects_wrong_field_type() -> Result<(), Box<dyn std::error::Error>> {
    let parts = Parts::valid();
    let bytes = parts.build(
        KEY_OCCURRED_AT,
        vec![(KEY_OCCURRED_AT, CborValue::Bytes(&[0x01]))],
    )?;
    assert_eq!(
        parse_peer_envelope(&bytes),
        Err(PeerEnvelopeError::MalformedEnvelope)
    );
    Ok(())
}

#[test]
fn rejects_time_too_large_for_signed_micros() -> Result<(), Box<dyn std::error::Error>> {
    let mut parts = Parts::valid();
    parts.occurred = u64::MAX;
    let bytes = parts.build("", vec![])?;
    assert_eq!(
        parse_peer_envelope(&bytes),
        Err(PeerEnvelopeError::InvalidTimestamp)
    );
    Ok(())
}

#[test]
fn rejects_non_cbor_bytes() {
    assert_eq!(
        parse_peer_envelope(&[0xff]),
        Err(PeerEnvelopeError::MalformedEnvelope)
    );
}

#[test]
fn rejects_root_that_is_not_a_map() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = encode(&CborValue::Uint(1))?;
    assert_eq!(
        parse_peer_envelope(&bytes),
        Err(PeerEnvelopeError::MalformedEnvelope)
    );
    Ok(())
}
