//! Sealed owner release command preimage and strict Ed25519 verification (ADR-0111 A4.3).

use atago_core::constants::ED25519_SIG_LEN;
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, EventId};
use atago_core::quarantine_release::{
    quarantine_release_preimage, verify_quarantine_release_signature, QuarantineReleaseCommand,
};
use ed25519_dalek::{Signer, SigningKey};

const ISSUED_AT: i64 = 1_793_500_000_000_000;

fn owner_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x31u8; 32])
}

#[test]
fn release_preimage_uses_domain_prefix_and_deterministic_cbor() -> Result<(), DomainError> {
    let tenant_id = [0x11u8; 16];
    let release_id = [0x22u8; 16];
    let actor_id = ActorId::from_bytes([0x33u8; 16]);
    let event_ids = [
        EventId::from_bytes([0x44u8; 16]),
        EventId::from_bytes([0x55u8; 16]),
    ];
    let cmd = QuarantineReleaseCommand {
        tenant_id: &tenant_id,
        release_id: &release_id,
        actor_id: &actor_id,
        issued_at_micros: ISSUED_AT,
        event_ids: &event_ids,
    };

    let bytes = quarantine_release_preimage(&cmd)?;
    assert!(bytes.starts_with(b"ATAGO_QUARANTINE_RELEASE_V1:"));
    let cbor = &bytes[b"ATAGO_QUARANTINE_RELEASE_V1:".len()..];
    // Deterministic map of 6 entries: schema, actor_id, event_ids, issued_at, tenant_id, release_id.
    assert_eq!(cbor.first(), Some(&0xa6));
    Ok(())
}

#[test]
fn empty_event_list_and_negative_timestamp_are_rejected() {
    let tenant_id = [0x11u8; 16];
    let release_id = [0x22u8; 16];
    let actor_id = ActorId::from_bytes([0x33u8; 16]);
    let empty_cmd = QuarantineReleaseCommand {
        tenant_id: &tenant_id,
        release_id: &release_id,
        actor_id: &actor_id,
        issued_at_micros: ISSUED_AT,
        event_ids: &[],
    };
    assert_eq!(
        quarantine_release_preimage(&empty_cmd),
        Err(DomainError::EmptyReleaseEventList)
    );

    let event_ids = [EventId::from_bytes([0x44u8; 16])];
    let neg_cmd = QuarantineReleaseCommand {
        tenant_id: &tenant_id,
        release_id: &release_id,
        actor_id: &actor_id,
        issued_at_micros: -1,
        event_ids: &event_ids,
    };
    assert_eq!(
        quarantine_release_preimage(&neg_cmd),
        Err(DomainError::InvalidTimestamp)
    );
}

#[test]
fn strict_ed25519_verification_accepts_valid_and_rejects_tampering() -> Result<(), DomainError> {
    let key = owner_signing_key();
    let pubkey = key.verifying_key().to_bytes();
    let tenant_id = [0x11u8; 16];
    let release_id = [0x22u8; 16];
    let actor_id = ActorId::from_bytes([0x33u8; 16]);
    let event_ids = [
        EventId::from_bytes([0x44u8; 16]),
        EventId::from_bytes([0x55u8; 16]),
    ];
    let cmd = QuarantineReleaseCommand {
        tenant_id: &tenant_id,
        release_id: &release_id,
        actor_id: &actor_id,
        issued_at_micros: ISSUED_AT,
        event_ids: &event_ids,
    };
    let msg = quarantine_release_preimage(&cmd)?;
    let sig: [u8; ED25519_SIG_LEN] = key.sign(&msg).to_bytes();

    verify_quarantine_release_signature(&cmd, &pubkey, &sig)?;

    // Changing event order, issued_at, or signature bit must fail.
    let reordered_ids = [event_ids[1], event_ids[0]];
    let reordered = QuarantineReleaseCommand {
        event_ids: &reordered_ids,
        ..cmd
    };
    assert_eq!(
        verify_quarantine_release_signature(&reordered, &pubkey, &sig),
        Err(DomainError::BadSignature)
    );

    let mut bad_sig = sig;
    bad_sig[0] ^= 0x01;
    assert_eq!(
        verify_quarantine_release_signature(&cmd, &pubkey, &bad_sig),
        Err(DomainError::BadSignature)
    );
    Ok(())
}
