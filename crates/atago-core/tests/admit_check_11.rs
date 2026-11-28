//! admit() check #11, capability certificate (SAD 4.7, section 5 row 11, section 9; ADR-0021).
//! One valid certificate is the base. Each rejected case changes exactly one thing from it, so
//! a test fails for the reason it names. Every rejection class has an accepted control, so an
//! always-reject or always-accept stub fails. Expected bytes come from Vektor Emas 003.

mod common;

use atago_core::capability_check::{check_capability, CertificateInput};
use atago_core::cbor::{encode, CborValue};
use atago_core::decision::RejectCode;
use atago_core::error::DomainError;
use atago_core::payload_shape::check_payload_bytes;
use common::{
    ACTOR_ID_HEX, CERT_HEX, NOT_AFTER_US, NOT_BEFORE_US, OWNER_PUB_HEX, SIG_HEX, TENANT_ID_HEX,
    VARIANTS,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const OK: Result<(), RejectCode> = Ok(());
const FORBIDDEN: Result<(), RejectCode> = Err(RejectCode::ForbiddenCapability);
/// Event time of Vektor Emas 001 (2026-11-01T00:00:00Z), microseconds.
const EVENT_TIME_US: i64 = 1_793_491_200_000_000;
/// Variants whose certificate is well formed and still covers the action `sale`.
const ACCEPTED_VARIANTS: [&str; 3] = ["actions_dua_urut_a", "actions_dua_urut_b", "actions_ganda"];
/// RFC 8032 test 1 public key: a valid key that is not the owner key.
const OTHER_VALID_KEY_HEX: &str =
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

struct Base {
    cert: Vec<u8>,
    sig: [u8; 64],
    owner: [u8; 32],
    tenant: [u8; 16],
    actor: [u8; 16],
    payload: Vec<u8>,
}

fn array_from_hex<const N: usize>(text: &str) -> Result<[u8; N], Box<dyn std::error::Error>> {
    let bytes = hex::decode(text)?;
    let array: [u8; N] = bytes.as_slice().try_into()?;
    Ok(array)
}

/// Payload bytes: root `schema`, `type`, `body`; body holds `actor_id` and text extras.
fn payload_bytes(
    event_type: &str,
    actor: &[u8; 16],
    body_extra: &[(&str, &str)],
) -> Result<Vec<u8>, DomainError> {
    let mut body: Vec<(&str, CborValue<'_>)> = vec![("actor_id", CborValue::Bytes(actor))];
    for (key, value) in body_extra {
        body.push((*key, CborValue::Text(value)));
    }
    let root = CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("type", CborValue::Text(event_type)),
        ("body", CborValue::Map(body)),
    ]);
    encode(&root)
}

fn base() -> Result<Base, Box<dyn std::error::Error>> {
    let actor: [u8; 16] = array_from_hex(ACTOR_ID_HEX)?;
    Ok(Base {
        cert: hex::decode(CERT_HEX)?,
        sig: array_from_hex(SIG_HEX)?,
        owner: array_from_hex(OWNER_PUB_HEX)?,
        tenant: array_from_hex(TENANT_ID_HEX)?,
        actor,
        payload: payload_bytes("sale", &actor, &[])?,
    })
}

fn run(
    parts: (&[u8], &[u8; 64], &[u8; 32], &[u8; 16]),
    payload: &[u8],
    occurred_at: i64,
) -> Result<(), RejectCode> {
    let view = check_payload_bytes(payload)?;
    let cert = CertificateInput {
        bytes: parts.0,
        owner_sig: parts.1,
        revoked: false,
    };
    check_capability(cert, parts.2, parts.3, &view, occurred_at)
}

fn run_base(base: &Base, occurred_at: i64) -> Result<(), RejectCode> {
    run(
        (&base.cert, &base.sig, &base.owner, &base.tenant),
        &base.payload,
        occurred_at,
    )
}

fn flipped(bytes: &[u8], bit: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    if let Some(byte) = out.get_mut(bit / 8) {
        *byte ^= 1u8 << (bit % 8);
    }
    out
}

#[test]
fn the_base_certificate_is_accepted() -> TestResult {
    assert_eq!(run_base(&base()?, EVENT_TIME_US), OK);
    Ok(())
}

#[test]
fn validity_window_is_inclusive_and_exact() -> TestResult {
    let b = base()?;
    assert_eq!(run_base(&b, NOT_BEFORE_US), OK);
    assert_eq!(run_base(&b, NOT_AFTER_US), OK);
    assert_eq!(run_base(&b, NOT_BEFORE_US - 1), FORBIDDEN);
    assert_eq!(run_base(&b, NOT_AFTER_US + 1), FORBIDDEN);
    for extreme in [i64::MIN, -1, 0, i64::MAX] {
        assert_eq!(run_base(&b, extreme), FORBIDDEN, "{extreme}");
    }
    Ok(())
}

#[test]
fn every_variant_gets_the_expected_result() -> TestResult {
    let b = base()?;
    assert_eq!(VARIANTS.len(), 16);
    for (name, cert_hex, sig_hex) in VARIANTS {
        let cert = hex::decode(cert_hex)?;
        let sig: [u8; 64] = array_from_hex(sig_hex)?;
        let expected = if ACCEPTED_VARIANTS.contains(name) {
            OK
        } else {
            FORBIDDEN
        };
        let result = run(
            (&cert, &sig, &b.owner, &b.tenant),
            &b.payload,
            EVENT_TIME_US,
        );
        assert_eq!(result, expected, "{name}");
    }
    Ok(())
}

#[test]
fn accepted_variant_names_exist_and_rejected_ones_are_not_empty() {
    for name in ACCEPTED_VARIANTS {
        assert!(
            VARIANTS.iter().any(|(known, _, _)| *known == name),
            "{name}"
        );
    }
    assert!(VARIANTS.len() > ACCEPTED_VARIANTS.len());
}

#[test]
fn every_flipped_bit_of_the_certificate_is_forbidden() -> TestResult {
    let b = base()?;
    for bit in 0..b.cert.len() * 8 {
        let cert = flipped(&b.cert, bit);
        let result = run(
            (&cert, &b.sig, &b.owner, &b.tenant),
            &b.payload,
            EVENT_TIME_US,
        );
        assert_eq!(result, FORBIDDEN, "cert bit {bit}");
    }
    Ok(())
}

#[test]
fn every_flipped_bit_of_the_signature_is_forbidden() -> TestResult {
    let b = base()?;
    for bit in 0..b.sig.len() * 8 {
        let sig: [u8; 64] = flipped(&b.sig, bit).as_slice().try_into()?;
        let result = run(
            (&b.cert, &sig, &b.owner, &b.tenant),
            &b.payload,
            EVENT_TIME_US,
        );
        assert_eq!(result, FORBIDDEN, "signature bit {bit}");
    }
    Ok(())
}

#[test]
fn every_flipped_bit_of_the_tenant_is_forbidden() -> TestResult {
    let b = base()?;
    for bit in 0..b.tenant.len() * 8 {
        let tenant: [u8; 16] = flipped(&b.tenant, bit).as_slice().try_into()?;
        let result = run(
            (&b.cert, &b.sig, &b.owner, &tenant),
            &b.payload,
            EVENT_TIME_US,
        );
        assert_eq!(result, FORBIDDEN, "tenant bit {bit}");
    }
    Ok(())
}

#[test]
fn every_flipped_bit_of_the_actor_is_forbidden() -> TestResult {
    let b = base()?;
    for bit in 0..b.actor.len() * 8 {
        let actor: [u8; 16] = flipped(&b.actor, bit).as_slice().try_into()?;
        let payload = payload_bytes("sale", &actor, &[])?;
        let result = run(
            (&b.cert, &b.sig, &b.owner, &b.tenant),
            &payload,
            EVENT_TIME_US,
        );
        assert_eq!(result, FORBIDDEN, "actor bit {bit}");
    }
    Ok(())
}

#[test]
fn wrong_weak_or_missing_owner_material_is_forbidden() -> TestResult {
    let b = base()?;
    let other: [u8; 32] = array_from_hex(OTHER_VALID_KEY_HEX)?;
    let mut identity_point = [0u8; 32];
    if let Some(first) = identity_point.first_mut() {
        *first = 1;
    }
    for (cause, owner) in [("other key", other), ("identity point", identity_point)] {
        let result = run(
            (&b.cert, &b.sig, &owner, &b.tenant),
            &b.payload,
            EVENT_TIME_US,
        );
        assert_eq!(result, FORBIDDEN, "{cause}");
    }
    let zero_sig = [0u8; 64];
    let result = run(
        (&b.cert, &zero_sig, &b.owner, &b.tenant),
        &b.payload,
        EVENT_TIME_US,
    );
    assert_eq!(result, FORBIDDEN, "all-zero signature");
    let result = run(
        (&[], &b.sig, &b.owner, &b.tenant),
        &b.payload,
        EVENT_TIME_US,
    );
    assert_eq!(result, FORBIDDEN, "empty certificate");
    Ok(())
}

#[test]
fn action_match_is_exact_and_case_sensitive() -> TestResult {
    let b = base()?;
    let parts = (&b.cert[..], &b.sig, &b.owner, &b.tenant);
    for (event_type, expected) in [
        ("sale", OK),
        ("Sale", FORBIDDEN),
        ("sale ", FORBIDDEN),
        (" sale", FORBIDDEN),
        ("void", FORBIDDEN),
        ("", FORBIDDEN),
    ] {
        let payload = payload_bytes(event_type, &b.actor, &[])?;
        assert_eq!(
            run(parts, &payload, EVENT_TIME_US),
            expected,
            "{event_type:?}"
        );
    }
    Ok(())
}

#[test]
fn claims_inside_the_body_never_grant_anything() -> TestResult {
    let b = base()?;
    let parts = (&b.cert[..], &b.sig, &b.owner, &b.tenant);
    let owner_role: &[(&str, &str)] = &[("role", "Owner")];
    let claimed: &[(&str, &str)] = &[("capabilities", "set_price")];
    let cases = [
        ("set_price", owner_role, FORBIDDEN),
        ("set_price", claimed, FORBIDDEN),
        ("sale", owner_role, OK),
    ];
    for (event_type, extra, expected) in cases {
        let payload = payload_bytes(event_type, &b.actor, extra)?;
        assert_eq!(
            run(parts, &payload, EVENT_TIME_US),
            expected,
            "{event_type}"
        );
    }
    Ok(())
}

#[test]
fn revoked_certificate_is_forbidden_even_inside_validity_window() -> TestResult {
    let b = base()?;
    let view = check_payload_bytes(&b.payload).map_err(|code| format!("{code:?}"))?;
    let revoked_cert = CertificateInput {
        bytes: &b.cert,
        owner_sig: &b.sig,
        revoked: true,
    };
    assert_eq!(
        check_capability(revoked_cert, &b.owner, &b.tenant, &view, EVENT_TIME_US),
        FORBIDDEN
    );
    Ok(())
}
