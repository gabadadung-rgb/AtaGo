//! Pure tests for `verify_release_command_pure` (ADR-0111 A4.3).

use atago_admit::lookup_cert::CertMaterial;
use atago_admit::quarantine_release::{
    verify_release_command_pure, ReleaseAuthError, SignedQuarantineRelease,
};
use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::RELEASE_QUARANTINE_ACTION;
use atago_core::ids::{ActorId, EventId};
use atago_core::quarantine_release::{quarantine_release_preimage, QuarantineReleaseCommand};
use ed25519_dalek::{Signer, SigningKey};

const TENANT: [u8; 16] = [0x11; 16];
const RELEASE_ID: [u8; 16] = [0x22; 16];
const ACTOR_ID: [u8; 16] = [0x33; 16];
const EVENT_ID: [u8; 16] = [0x44; 16];
const NOW_US: i64 = 1_700_000_000_000_000;
const CAP_CERT_PREFIX: &[u8] = b"ATAGO_CAP_CERT_V1:";

fn make_cert(
    owner_key: &SigningKey,
    tenant_id: &[u8; 16],
    actions: Vec<&str>,
    not_before: u64,
    not_after: u64,
) -> Result<CertMaterial, Box<dyn std::error::Error>> {
    let cert = CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("tenant_id", CborValue::Bytes(tenant_id)),
        ("actor_id", CborValue::Bytes(&ACTOR_ID)),
        ("actions", CborValue::TextList(actions)),
        ("not_before", CborValue::Uint(not_before)),
        ("not_after", CborValue::Uint(not_after)),
    ]);
    let cert_cbor = encode(&cert)?;
    let mut msg = Vec::with_capacity(CAP_CERT_PREFIX.len() + cert_cbor.len());
    msg.extend_from_slice(CAP_CERT_PREFIX);
    msg.extend_from_slice(&cert_cbor);
    let owner_sig = owner_key.sign(&msg).to_bytes();
    Ok(CertMaterial {
        cert_cbor,
        owner_sig,
        revoked: false,
    })
}

fn sign_cmd(
    actor_key: &SigningKey,
    issued_at_micros: i64,
    event_ids: Vec<[u8; 16]>,
) -> Result<SignedQuarantineRelease, Box<dyn std::error::Error>> {
    let eids: Vec<EventId> = event_ids.iter().copied().map(EventId::from_bytes).collect();
    let aid = ActorId::from_bytes(ACTOR_ID);
    let sig = if eids.is_empty() || issued_at_micros < 0 {
        [0u8; 64]
    } else {
        let cmd = QuarantineReleaseCommand {
            tenant_id: &TENANT,
            release_id: &RELEASE_ID,
            actor_id: &aid,
            issued_at_micros,
            event_ids: &eids,
        };
        let pre = quarantine_release_preimage(&cmd)?;
        actor_key.sign(&pre).to_bytes()
    };
    Ok(SignedQuarantineRelease {
        release_id: RELEASE_ID,
        actor_id: ACTOR_ID,
        issued_at_micros,
        event_ids,
        owner_sig_ed25519: sig,
    })
}

#[test]
fn valid_release_command_passes_even_when_release_action_is_on_second_cert(
) -> Result<(), Box<dyn std::error::Error>> {
    let owner_key = SigningKey::from_bytes(&[0xA1; 32]);
    let actor_key = SigningKey::from_bytes(&[0xB2; 32]);
    let owner_pub = owner_key.verifying_key().to_bytes();
    let actor = ActorRecord {
        actor_id: ActorId::from_bytes(ACTOR_ID),
        ed25519_pub: actor_key.verifying_key().to_bytes(),
        status: ActorStatus::Active,
    };
    let cert_sale = make_cert(
        &owner_key,
        &TENANT,
        vec!["sale"],
        1_000,
        u64::try_from(NOW_US)? + 1_000_000,
    )?;
    let cert_rel = make_cert(
        &owner_key,
        &TENANT,
        vec![RELEASE_QUARANTINE_ACTION],
        1_000,
        u64::try_from(NOW_US)? + 1_000_000,
    )?;
    let req = sign_cmd(&actor_key, NOW_US, vec![EVENT_ID])?;
    assert_eq!(
        verify_release_command_pure(
            &TENANT,
            &owner_pub,
            &actor,
            &[cert_sale, cert_rel],
            NOW_US,
            &req
        ),
        Ok(())
    );
    Ok(())
}

#[test]
fn invalid_release_commands_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let owner_key = SigningKey::from_bytes(&[0xA1; 32]);
    let actor_key = SigningKey::from_bytes(&[0xB2; 32]);
    let other_key = SigningKey::from_bytes(&[0xC3; 32]);
    let owner_pub = owner_key.verifying_key().to_bytes();
    let actor = ActorRecord {
        actor_id: ActorId::from_bytes(ACTOR_ID),
        ed25519_pub: actor_key.verifying_key().to_bytes(),
        status: ActorStatus::Active,
    };
    let cert_rel = make_cert(
        &owner_key,
        &TENANT,
        vec![RELEASE_QUARANTINE_ACTION],
        1_000,
        u64::try_from(NOW_US)? + 2_000_000_000,
    )?;
    let cert_no_action = make_cert(
        &owner_key,
        &TENANT,
        vec!["sale"],
        1_000,
        u64::try_from(NOW_US)? + 2_000_000_000,
    )?;

    let empty = sign_cmd(&actor_key, NOW_US, vec![])?;
    assert_eq!(
        verify_release_command_pure(
            &TENANT,
            &owner_pub,
            &actor,
            std::slice::from_ref(&cert_rel),
            NOW_US,
            &empty
        ),
        Err(ReleaseAuthError::EmptyEventList)
    );

    let neg = sign_cmd(&actor_key, -1, vec![EVENT_ID])?;
    assert_eq!(
        verify_release_command_pure(
            &TENANT,
            &owner_pub,
            &actor,
            std::slice::from_ref(&cert_rel),
            NOW_US,
            &neg
        ),
        Err(ReleaseAuthError::InvalidTimestamp)
    );

    let future = sign_cmd(&actor_key, NOW_US + 16 * 60 * 1_000_000, vec![EVENT_ID])?;
    assert_eq!(
        verify_release_command_pure(
            &TENANT,
            &owner_pub,
            &actor,
            std::slice::from_ref(&cert_rel),
            NOW_US,
            &future
        ),
        Err(ReleaseAuthError::FutureIssuedAt)
    );

    let valid = sign_cmd(&actor_key, NOW_US, vec![EVENT_ID])?;
    assert_eq!(
        verify_release_command_pure(
            &TENANT,
            &owner_pub,
            &actor,
            &[cert_no_action],
            NOW_US,
            &valid
        ),
        Err(ReleaseAuthError::ForbiddenOrBadSignature)
    );

    let bad_sig = sign_cmd(&other_key, NOW_US, vec![EVENT_ID])?;
    assert_eq!(
        verify_release_command_pure(
            &TENANT,
            &owner_pub,
            &actor,
            std::slice::from_ref(&cert_rel),
            NOW_US,
            &bad_sig
        ),
        Err(ReleaseAuthError::ForbiddenOrBadSignature)
    );

    let expired_cert = make_cert(
        &owner_key,
        &TENANT,
        vec![RELEASE_QUARANTINE_ACTION],
        100,
        200,
    )?;
    assert_eq!(
        verify_release_command_pure(&TENANT, &owner_pub, &actor, &[expired_cert], NOW_US, &valid),
        Err(ReleaseAuthError::ForbiddenOrBadSignature)
    );
    Ok(())
}

#[test]
fn suspended_or_revoked_actor_and_revoked_cert_cannot_authorize_release(
) -> Result<(), Box<dyn std::error::Error>> {
    let owner_key = SigningKey::from_bytes(&[0xA1; 32]);
    let actor_key = SigningKey::from_bytes(&[0xB2; 32]);
    let owner_pub = owner_key.verifying_key().to_bytes();
    let req = sign_cmd(&actor_key, NOW_US, vec![EVENT_ID])?;
    let active_rel = make_cert(
        &owner_key,
        &TENANT,
        vec![RELEASE_QUARANTINE_ACTION],
        1_000,
        u64::try_from(NOW_US)? + 1_000_000,
    )?;

    for bad_status in [ActorStatus::Suspended, ActorStatus::Revoked] {
        let actor = ActorRecord {
            actor_id: ActorId::from_bytes(ACTOR_ID),
            ed25519_pub: actor_key.verifying_key().to_bytes(),
            status: bad_status,
        };
        assert_eq!(
            verify_release_command_pure(
                &TENANT,
                &owner_pub,
                &actor,
                std::slice::from_ref(&active_rel),
                NOW_US,
                &req
            ),
            Err(ReleaseAuthError::ForbiddenOrBadSignature)
        );
    }

    let active_actor = ActorRecord {
        actor_id: ActorId::from_bytes(ACTOR_ID),
        ed25519_pub: actor_key.verifying_key().to_bytes(),
        status: ActorStatus::Active,
    };
    let mut revoked_rel = active_rel.clone();
    revoked_rel.revoked = true;
    assert_eq!(
        verify_release_command_pure(
            &TENANT,
            &owner_pub,
            &active_actor,
            std::slice::from_ref(&revoked_rel),
            NOW_US,
            &req
        ),
        Err(ReleaseAuthError::ForbiddenOrBadSignature)
    );
    assert_eq!(
        verify_release_command_pure(
            &TENANT,
            &owner_pub,
            &active_actor,
            &[revoked_rel, active_rel],
            NOW_US,
            &req
        ),
        Ok(())
    );
    Ok(())
}
