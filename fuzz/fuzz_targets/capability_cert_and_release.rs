#![no_main]
//! Target E: capability certificate parsing/issuance and quarantine release verification (ADR-0132).

use std::sync::OnceLock;

use atago_core::admit_stages_authorize::CertificateInput;
use atago_core::capability_check::{
    cert_window_from_cbor, check_capability, check_certificate,
    validate_capability_cert_for_issuance,
};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    CAP_CERT_SIGNATURE_PREFIX, ED25519_PUBKEY_LEN, ED25519_SEED_LEN, ED25519_SIG_LEN, KEY_ACTIONS,
    KEY_ACTOR_ID, KEY_NOT_AFTER, KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID, UUID_LEN,
};
use atago_core::ids::{ActorId, EventId};
use atago_core::payload_shape::PayloadView;
use atago_core::quarantine_release::{
    quarantine_release_preimage, verify_quarantine_release_signature, QuarantineReleaseCommand,
};
use atago_core::signer::{ActorSignerPort, SoftwareEd25519ActorSigner};
use libfuzzer_sys::fuzz_target;
use zeroize::Zeroizing;

struct CapKeys {
    tenant_id: [u8; UUID_LEN],
    actor_id: ActorId,
    owner_signer: SoftwareEd25519ActorSigner,
    owner_pub: [u8; ED25519_PUBKEY_LEN],
    actor_signer: SoftwareEd25519ActorSigner,
    actor_pub: [u8; ED25519_PUBKEY_LEN],
}

fn cap_keys() -> &'static CapKeys {
    static CACHE: OnceLock<CapKeys> = OnceLock::new();
    CACHE.get_or_init(|| {
        let tenant_id = [0x91u8; UUID_LEN];
        let actor_id = ActorId::from_bytes([0x92u8; UUID_LEN]);
        let owner_id = ActorId::from_bytes([0x93u8; UUID_LEN]);
        let owner_signer =
            SoftwareEd25519ActorSigner::new(owner_id, Zeroizing::new([0x2Au8; ED25519_SEED_LEN]));
        let owner_pub = owner_signer.public_key_bytes();
        let actor_signer =
            SoftwareEd25519ActorSigner::new(actor_id, Zeroizing::new([0x3Bu8; ED25519_SEED_LEN]));
        let actor_pub = actor_signer.public_key_bytes();
        CapKeys {
            tenant_id,
            actor_id,
            owner_signer,
            owner_pub,
            actor_signer,
            actor_pub,
        }
    })
}

fn read_i64_be(slice: &[u8]) -> i64 {
    let mut buf = [0u8; 8];
    for (dst, src) in buf.iter_mut().zip(slice.iter()) {
        *dst = *src;
    }
    i64::from_be_bytes(buf)
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 18 {
        return;
    }
    let k = cap_keys();
    let flags = data[0];
    let count = usize::from(data[1] & 0x07);
    let occurred_at = read_i64_be(&data[2..10]);
    let issued_at = read_i64_be(&data[10..18]);
    let tail = &data[18..];

    let w1 = cert_window_from_cbor(tail);
    let w2 = cert_window_from_cbor(tail);
    assert_eq!(w1.is_ok(), w2.is_ok());

    let dummy_sig = [flags; ED25519_SIG_LEN];
    let i1 = validate_capability_cert_for_issuance(
        tail,
        &dummy_sig,
        &k.owner_pub,
        &k.tenant_id,
        k.actor_id.as_bytes(),
    );
    let i2 = validate_capability_cert_for_issuance(
        tail,
        &dummy_sig,
        &k.owner_pub,
        &k.tenant_id,
        k.actor_id.as_bytes(),
    );
    assert_eq!(i1.is_ok(), i2.is_ok());

    let cert_map = CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(1)),
        (KEY_TENANT_ID, CborValue::Bytes(&k.tenant_id)),
        (KEY_ACTOR_ID, CborValue::Bytes(k.actor_id.as_bytes())),
        (KEY_ACTIONS, CborValue::TextList(vec!["sale"])),
        (KEY_NOT_BEFORE, CborValue::Uint(100)),
        (KEY_NOT_AFTER, CborValue::Uint(10_000)),
    ]);
    let cert_bytes = encode(&cert_map).unwrap_or_default();
    let mut cert_msg = Vec::with_capacity(CAP_CERT_SIGNATURE_PREFIX.len() + cert_bytes.len());
    cert_msg.extend_from_slice(CAP_CERT_SIGNATURE_PREFIX);
    cert_msg.extend_from_slice(&cert_bytes);
    let mut sig = k
        .owner_signer
        .sign_actor_preimage(&cert_msg)
        .unwrap_or([0u8; ED25519_SIG_LEN]);
    if flags & 1 != 0 {
        sig[0] ^= 0xFF;
    }
    let cert_in = CertificateInput {
        bytes: &cert_bytes,
        owner_sig: &sig,
        revoked: flags & 2 != 0,
    };
    let action = if flags & 4 == 0 { "sale" } else { "other" };
    let r1 = check_certificate(
        cert_in,
        &k.owner_pub,
        &k.tenant_id,
        k.actor_id.as_bytes(),
        action,
        occurred_at,
    );
    let r2 = check_certificate(
        cert_in,
        &k.owner_pub,
        &k.tenant_id,
        k.actor_id.as_bytes(),
        action,
        occurred_at,
    );
    assert_eq!(r1, r2);

    let view = PayloadView {
        schema: 1,
        event_type: action,
        actor_id: k.actor_id,
    };
    assert_eq!(
        r1,
        check_capability(cert_in, &k.owner_pub, &k.tenant_id, &view, occurred_at)
    );

    let mut event_ids = Vec::with_capacity(count);
    for idx in 0..count {
        let seed_byte = tail.get(idx).copied().unwrap_or(idx as u8);
        event_ids.push(EventId::from_bytes([seed_byte; UUID_LEN]));
    }
    let release_id = [flags; UUID_LEN];
    let cmd = QuarantineReleaseCommand {
        tenant_id: &k.tenant_id,
        release_id: &release_id,
        actor_id: &k.actor_id,
        issued_at_micros: issued_at,
        event_ids: &event_ids,
    };
    let p1 = quarantine_release_preimage(&cmd);
    let p2 = quarantine_release_preimage(&cmd);
    assert_eq!(p1, p2);
    if let Ok(pre) = p1 {
        let mut r_sig = k
            .actor_signer
            .sign_actor_preimage(&pre)
            .unwrap_or([0u8; ED25519_SIG_LEN]);
        assert!(verify_quarantine_release_signature(&cmd, &k.actor_pub, &r_sig).is_ok());
        r_sig[0] ^= 0x01;
        assert!(verify_quarantine_release_signature(&cmd, &k.actor_pub, &r_sig).is_err());
    }
});
