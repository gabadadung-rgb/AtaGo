//! Vektor Emas 003: capability certificate bytes and owner signature (SAD 4.7, ADR-0006,
//! ADR-0021). The expected bytes come from `hitung_vektor_003.py`, an independent Python
//! computation. These values must never be edited to make code pass.

mod common;

use atago_core::capability_check::{check_capability, required_action, CertificateInput};
use atago_core::cbor::{decode_deterministic, encode, CborValue};
use atago_core::constants::CAP_CERT_SIGNATURE_PREFIX;
use atago_core::decision::RejectCode;
use atago_core::error::DomainError;
use atago_core::payload_shape::check_payload_bytes;
use atago_core::signature::verify_ed25519;
use common::{
    ACTOR_ID_HEX, CERT_HEX, CERT_LEN, NOT_AFTER_US, NOT_BEFORE_US, OWNER_PUB_HEX, SIG_HEX,
    TENANT_ID_HEX, WRONG_SIGNATURES,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Event time of Vektor Emas 001 (2026-11-01T00:00:00Z), microseconds.
const V1_OCCURRED_AT_US: i64 = 1_793_491_200_000_000;
/// Payload of Vektor Emas 001, 51 bytes.
const V1_PAYLOAD_HEX: &str = "a364626f6479a1686163746f725f696450019a11010000700080000000000000a164747970656473616c6566736368656d6101";

fn array_from_hex<const N: usize>(text: &str) -> Result<[u8; N], Box<dyn std::error::Error>> {
    let bytes = hex::decode(text)?;
    let array: [u8; N] = bytes.as_slice().try_into()?;
    Ok(array)
}

fn certificate_message(cert: &[u8]) -> Vec<u8> {
    [CAP_CERT_SIGNATURE_PREFIX, cert].concat()
}

#[test]
fn signature_prefix_is_18_bytes_and_exact() {
    assert_eq!(CAP_CERT_SIGNATURE_PREFIX, b"ATAGO_CAP_CERT_V1:");
    assert_eq!(CAP_CERT_SIGNATURE_PREFIX.len(), 18);
}

#[test]
fn certificate_length_matches_the_vector() -> TestResult {
    assert_eq!(hex::decode(CERT_HEX)?.len(), CERT_LEN);
    Ok(())
}

#[test]
fn rust_encoder_reproduces_the_python_certificate_bytes() -> TestResult {
    let tenant = hex::decode(TENANT_ID_HEX)?;
    let actor = hex::decode(ACTOR_ID_HEX)?;
    let not_before = u64::try_from(NOT_BEFORE_US)?;
    let not_after = u64::try_from(NOT_AFTER_US)?;
    let certificate = CborValue::Map(vec![
        ("schema", CborValue::Uint(1)),
        ("tenant_id", CborValue::Bytes(&tenant)),
        ("actor_id", CborValue::Bytes(&actor)),
        ("actions", CborValue::TextList(vec!["sale"])),
        ("not_before", CborValue::Uint(not_before)),
        ("not_after", CborValue::Uint(not_after)),
    ]);
    assert_eq!(encode(&certificate)?, hex::decode(CERT_HEX)?);
    Ok(())
}

#[test]
fn certificate_decodes_and_reencodes_to_the_same_bytes() -> TestResult {
    let cert = hex::decode(CERT_HEX)?;
    let decoded = decode_deterministic(&cert)?;
    assert_eq!(encode(&decoded)?, cert);
    Ok(())
}

#[test]
fn owner_signature_verifies_over_prefix_and_certificate() -> TestResult {
    let owner: [u8; 32] = array_from_hex(OWNER_PUB_HEX)?;
    let sig: [u8; 64] = array_from_hex(SIG_HEX)?;
    let message = certificate_message(&hex::decode(CERT_HEX)?);
    assert_eq!(verify_ed25519(&owner, &message, &sig), Ok(()));
    Ok(())
}

#[test]
fn every_wrong_signature_fails_plain_verification() -> TestResult {
    let owner: [u8; 32] = array_from_hex(OWNER_PUB_HEX)?;
    let message = certificate_message(&hex::decode(CERT_HEX)?);
    assert_eq!(WRONG_SIGNATURES.len(), 4);
    for (cause, sig_hex) in WRONG_SIGNATURES {
        let sig: [u8; 64] = array_from_hex(sig_hex)?;
        assert_eq!(
            verify_ed25519(&owner, &message, &sig),
            Err(DomainError::BadSignature),
            "{cause}"
        );
    }
    Ok(())
}

#[test]
fn validity_window_contains_the_vector_001_event_time() {
    const { assert!(NOT_BEFORE_US <= V1_OCCURRED_AT_US) };
    const { assert!(V1_OCCURRED_AT_US <= NOT_AFTER_US) };
}

#[test]
fn required_action_of_a_type_is_the_type_name() {
    assert_eq!(required_action("sale"), "sale");
    assert_eq!(required_action("Sale"), "Sale");
}

#[test]
fn certificate_is_accepted_for_the_vector_001_event() -> TestResult {
    let cert = hex::decode(CERT_HEX)?;
    let sig: [u8; 64] = array_from_hex(SIG_HEX)?;
    let owner: [u8; 32] = array_from_hex(OWNER_PUB_HEX)?;
    let tenant: [u8; 16] = array_from_hex(TENANT_ID_HEX)?;
    let actor: [u8; 16] = array_from_hex(ACTOR_ID_HEX)?;
    let payload = hex::decode(V1_PAYLOAD_HEX)?;
    let view = check_payload_bytes(&payload).map_err(|code| format!("{code:?}"))?;
    assert_eq!(view.actor_id.as_bytes(), &actor);
    let cert_input = CertificateInput {
        bytes: &cert,
        owner_sig: &sig,
        revoked: false,
    };
    let result = check_capability(cert_input, &owner, &tenant, &view, V1_OCCURRED_AT_US);
    assert_eq!(result, Ok(()));
    Ok(())
}

#[test]
fn every_wrong_signature_is_forbidden_capability() -> TestResult {
    let cert = hex::decode(CERT_HEX)?;
    let owner: [u8; 32] = array_from_hex(OWNER_PUB_HEX)?;
    let tenant: [u8; 16] = array_from_hex(TENANT_ID_HEX)?;
    let payload = hex::decode(V1_PAYLOAD_HEX)?;
    let view = check_payload_bytes(&payload).map_err(|code| format!("{code:?}"))?;
    for (cause, sig_hex) in WRONG_SIGNATURES {
        let sig: [u8; 64] = array_from_hex(sig_hex)?;
        let cert_input = CertificateInput {
            bytes: &cert,
            owner_sig: &sig,
            revoked: false,
        };
        let result = check_capability(cert_input, &owner, &tenant, &view, V1_OCCURRED_AT_US);
        assert_eq!(result, Err(RejectCode::ForbiddenCapability), "{cause}");
    }
    Ok(())
}
