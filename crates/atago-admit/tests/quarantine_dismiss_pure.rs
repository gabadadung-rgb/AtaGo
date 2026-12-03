//! Red-phase tests for Fase 10A (`ADR-0041`, `ADR-0135`):
//! Pure authorization & outcome serialization for owner quarantine dismissal (`DUPLICATE_REVERSAL`).

use atago_admit::apply::QUARANTINE_REASON_OFFLINE_WINDOW;
use atago_admit::quarantine_release::{
    item_outcomes_to_json, verify_dismiss_command_pure, DismissAuthError, EventReleaseOutcome,
    EventReleaseReport, SignedQuarantineDismiss,
};
use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::capability_check::CertificateInput;
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    CAP_CERT_SIGNATURE_PREFIX, DISMISS_QUARANTINE_ACTION, ED25519_SIG_LEN, QUARANTINE_TTL_MICROS,
};
use atago_core::ids::{ActorId, EventId};
use atago_core::quarantine_release::{quarantine_dismiss_preimage, QuarantineDismissCommand};
use ed25519_dalek::{Signer, SigningKey};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const T0_US: i64 = 1_750_000_000_000_000;
const HOUR_US: i64 = 3_600 * 1_000_000;

fn id_with(tag: u8) -> [u8; 16] {
    let mut out = [0x10u8; 16];
    out[0] = tag;
    out[15] = tag;
    out
}

fn sign_dismiss_cert(
    owner_key: &SigningKey,
    tenant_id: &[u8; 16],
    actor_id: &[u8; 16],
    actions: &[&str],
) -> TestResult<(Vec<u8>, [u8; ED25519_SIG_LEN])> {
    let cert_cbor = encode(&CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("tenant_id", CborValue::Bytes(tenant_id)),
        ("actor_id", CborValue::Bytes(actor_id)),
        ("actions", CborValue::TextList(actions.to_vec())),
        (
            "not_before",
            CborValue::Uint(u64::try_from(T0_US - 10 * HOUR_US)?),
        ),
        (
            "not_after",
            CborValue::Uint(u64::try_from(T0_US + QUARANTINE_TTL_MICROS)?),
        ),
    ]))?;
    let mut pre = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_cbor.len());
    pre.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    pre.extend_from_slice(&cert_cbor);
    let sig = owner_key.sign(&pre).to_bytes();
    Ok((cert_cbor, sig))
}

#[test]
fn verify_dismiss_command_pure_enforces_capability_reason_and_signature() -> TestResult {
    let tenant_id = id_with(0x01);
    let dismiss_id = id_with(0x02);
    let actor_bytes = id_with(0x03);
    let ev_bytes = id_with(0x04);
    let owner_key = SigningKey::from_bytes(&[0x11u8; 32]);
    let owner_pub = owner_key.verifying_key().to_bytes();
    let actor_key = SigningKey::from_bytes(&[0x22u8; 32]);
    let actor_record = ActorRecord {
        actor_id: ActorId::from_bytes(actor_bytes),
        ed25519_pub: actor_key.verifying_key().to_bytes(),
        status: ActorStatus::Active,
    };

    let (cert_cbor, cert_sig) = sign_dismiss_cert(
        &owner_key,
        &tenant_id,
        &actor_bytes,
        &[DISMISS_QUARANTINE_ACTION],
    )?;
    let certs = [CertificateInput {
        bytes: &cert_cbor,
        owner_sig: &cert_sig,
        revoked: false,
    }];

    let actor_id = ActorId::from_bytes(actor_bytes);
    let event_ids_core = [EventId::from_bytes(ev_bytes)];
    let pre = quarantine_dismiss_preimage(&QuarantineDismissCommand {
        tenant_id: &tenant_id,
        dismiss_id: &dismiss_id,
        actor_id: &actor_id,
        issued_at_micros: T0_US,
        reason: "DUPLICATE_REVERSAL",
        event_ids: &event_ids_core,
    })?;
    let valid_req = SignedQuarantineDismiss {
        dismiss_id,
        actor_id: actor_bytes,
        issued_at_micros: T0_US,
        reason: "DUPLICATE_REVERSAL".to_owned(),
        event_ids: vec![ev_bytes],
        owner_sig_ed25519: actor_key.sign(&pre).to_bytes(),
    };
    verify_dismiss_command_pure(
        &tenant_id,
        &owner_pub,
        &actor_record,
        &certs,
        T0_US,
        &valid_req,
    )?;

    let non_dup = SignedQuarantineDismiss {
        reason: QUARANTINE_REASON_OFFLINE_WINDOW.to_owned(),
        ..valid_req.clone()
    };
    assert_eq!(
        verify_dismiss_command_pure(
            &tenant_id,
            &owner_pub,
            &actor_record,
            &certs,
            T0_US,
            &non_dup
        ),
        Err(DismissAuthError::NonDismissibleReason)
    );

    let future = SignedQuarantineDismiss {
        issued_at_micros: T0_US + 3_600_000_000,
        ..valid_req.clone()
    };
    assert_eq!(
        verify_dismiss_command_pure(
            &tenant_id,
            &owner_pub,
            &actor_record,
            &certs,
            T0_US,
            &future
        ),
        Err(DismissAuthError::FutureIssuedAt)
    );

    let mut bad_sig = valid_req;
    bad_sig.owner_sig_ed25519[0] ^= 0xff;
    assert_eq!(
        verify_dismiss_command_pure(
            &tenant_id,
            &owner_pub,
            &actor_record,
            &certs,
            T0_US,
            &bad_sig
        ),
        Err(DismissAuthError::ForbiddenOrBadSignature)
    );

    let json = item_outcomes_to_json(&[EventReleaseReport {
        event_id: ev_bytes,
        outcome: EventReleaseOutcome::ExpiredBeyondTtl,
    }]);
    assert!(json.contains("\"QUARANTINE_EXPIRED\""));
    Ok(())
}
